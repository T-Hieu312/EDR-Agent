"""Tail Ubuntu audit, authentication, and Apache logs into normalized events."""
import datetime as dt
import hashlib
import json
import logging
import os
import re
import shlex
import socket
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("edr.linux_collector")

AUDIT_TIME = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")
APACHE_ACCESS = re.compile(
    r'^(?P<client>\S+) \S+ (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}|-) (?P<bytes>\d+|-) '
    r'"(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"$'
)
APACHE_ERROR = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\](?: \[[^\]]+\])*(?: \[pid [^\]]+\])?"
    r"(?: \[client [^\]]+\])? (?P<message>.*)$"
)
AUTH_PREFIX = re.compile(r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+\S+\s+(?P<message>.*)$")
AUTH_FAILURE = re.compile(r"failed password|authentication failure|invalid user", re.IGNORECASE)
AUTH_SUCCESS = re.compile(r"accepted (?:password|publickey)", re.IGNORECASE)
AUDIT_EXEC_SYSCALLS = {"59", "221", "322", "281"}


class LinuxLogCollector:
    def __init__(
        self,
        logs: dict[str, list[str]],
        cursor_file: str,
        poll_interval: float = 1,
    ):
        self.logs = {
            str(kind): [Path(path) for path in paths]
            for kind, paths in logs.items()
        }
        self.cursor_file = Path(cursor_file)
        self.poll_interval = max(0.1, float(poll_interval))
        self.hostname = socket.gethostname()
        self._audit_keys: dict[str, str] = {}
        self.cursors = self._load_cursors()

    def _load_cursors(self) -> dict[str, dict[str, int]]:
        if not self.cursor_file.exists():
            return {}
        try:
            data = json.loads(self.cursor_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Cannot read Linux collector cursor {self.cursor_file}: {error}") from error
        if not isinstance(data, dict):
            raise RuntimeError(f"Linux collector cursor must contain a JSON object: {self.cursor_file}")
        if "files" in data:
            files = data["files"]
            audit_keys = data.get("audit_keys", {})
            if not isinstance(files, dict) or not isinstance(audit_keys, dict):
                raise RuntimeError(f"Linux collector cursor has an invalid structure: {self.cursor_file}")
            self._audit_keys = audit_keys
            return files
        return data

    def _save_cursors(self) -> None:
        self.cursor_file.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.cursor_file.with_name(self.cursor_file.name + ".tmp")
        try:
            with temp_path.open("w", encoding="utf-8") as file:
                json.dump(
                    {"files": self.cursors, "audit_keys": self._audit_keys},
                    file,
                    separators=(",", ":"),
                )
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, self.cursor_file)
        finally:
            if temp_path.exists():
                temp_path.unlink()

    @staticmethod
    def _timestamp(value: str | None, kind: str) -> str:
        if kind == "auditd" and value:
            match = AUDIT_TIME.search(value)
            if match:
                return dt.datetime.fromtimestamp(
                    float(match.group(1)), tz=dt.timezone.utc
                ).isoformat()
        if kind == "apache_access" and value:
            try:
                return dt.datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").isoformat()
            except ValueError:
                pass
        if kind == "apache_error" and value:
            try:
                return dt.datetime.strptime(value, "%a %b %d %H:%M:%S.%f %Y").astimezone().isoformat()
            except ValueError:
                pass
        if kind == "auth":
            match = AUTH_PREFIX.match(value or "")
            if match:
                now = dt.datetime.now().astimezone()
                try:
                    parsed = dt.datetime.strptime(match.group("timestamp"), "%b %d %H:%M:%S")
                    return parsed.replace(year=now.year, tzinfo=now.tzinfo).isoformat()
                except ValueError:
                    pass
        return dt.datetime.now(dt.timezone.utc).isoformat()

    @classmethod
    def _parse_audit(
        cls, line: str, audit_keys: dict[str, str] | None = None
    ) -> tuple[str, dict[str, Any], str] | None:
        try:
            fields = {
                key: value
                for token in shlex.split(line)
                if "=" in token
                for key, value in [token.split("=", 1)]
            }
        except ValueError:
            return None

        record_type = fields.get("type", "")
        key = fields.get("key", "").strip('"')
        syscall = fields.get("syscall", "")
        audit_match = AUDIT_TIME.search(line)
        serial = audit_match.group(2) if audit_match else None
        if record_type == "SYSCALL" and key.startswith("edr_") and serial and audit_keys is not None:
            audit_keys[serial] = key
            while len(audit_keys) > 10000:
                audit_keys.pop(next(iter(audit_keys)))
        if key == "edr_exec" or (record_type == "SYSCALL" and syscall in AUDIT_EXEC_SYSCALLS):
            event_type = "process_create"
        elif key.startswith("edr_") and record_type in {"SYSCALL", "PATH"}:
            event_type = "file_activity"
        elif record_type == "PATH" and serial and (audit_keys or {}).get(serial) in {
            "edr_apache", "edr_webroot",
        }:
            key = audit_keys[serial]
            event_type = "file_activity"
        elif record_type == "EOE" and serial and audit_keys is not None:
            audit_keys.pop(serial, None)
            return None
        else:
            return None
        return event_type, {
            "audit_type": record_type,
            "audit_key": key,
            "fields": fields,
            "message": line.rstrip(),
        }, cls._timestamp(line, "auditd")

    @classmethod
    def _parse_line(
        cls, kind: str, line: str, audit_keys: dict[str, str] | None = None
    ) -> tuple[str, dict[str, Any], str] | None:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if kind == "auditd":
            return cls._parse_audit(line, audit_keys)
        if kind == "auth":
            match = AUTH_PREFIX.match(line)
            message = match.group("message") if match else line
            if AUTH_FAILURE.search(message):
                event_type = "authentication_failure"
            elif AUTH_SUCCESS.search(message):
                event_type = "authentication_success"
            elif "sudo" in message.casefold():
                event_type = "privilege_escalation"
            else:
                event_type = "auth_log"
            return event_type, {"message": message}, cls._timestamp(line, "auth")
        if kind == "apache_access":
            match = APACHE_ACCESS.match(line)
            if not match:
                return "web_access", {"message": line}, cls._timestamp(None, kind)
            values = match.groupdict()
            request = values.pop("request")
            request_parts = request.split(" ", 2)
            values.update({
                "method": request_parts[0] if request_parts else "",
                "path": request_parts[1] if len(request_parts) > 1 else "",
                "protocol": request_parts[2] if len(request_parts) > 2 else "",
                "status": int(values["status"]) if values["status"].isdigit() else None,
                "bytes": int(values["bytes"]) if values["bytes"].isdigit() else None,
            })
            return "web_access", values, cls._timestamp(values.get("timestamp"), kind)
        if kind == "apache_error":
            match = APACHE_ERROR.match(line)
            values = match.groupdict() if match else {"message": line}
            return "web_error", values, cls._timestamp(values.get("timestamp"), kind)
        return "log_event", {"message": line}, dt.datetime.now(dt.timezone.utc).isoformat()

    def _cursor_for(self, path: Path, stat: os.stat_result) -> dict[str, int]:
        name = str(path.resolve())
        cursor = self.cursors.get(name)
        if cursor is None:
            cursor = {"device": stat.st_dev, "inode": stat.st_ino, "offset": stat.st_size}
            self.cursors[name] = cursor
            log.info("Starting Linux log collection at end of %s", path)
            self._save_cursors()
        elif cursor["device"] != stat.st_dev or cursor["inode"] != stat.st_ino or cursor["offset"] > stat.st_size:
            cursor = {"device": stat.st_dev, "inode": stat.st_ino, "offset": 0}
            self.cursors[name] = cursor
            log.info("Detected rotation or truncation of %s; reading from start", path)
            self._save_cursors()
        return cursor

    def _read_file(self, kind: str, path: Path):
        stat = path.stat()
        cursor = self._cursor_for(path, stat)
        with path.open("rb") as file:
            file.seek(cursor["offset"])
            while True:
                start = file.tell()
                raw_line = file.readline()
                if not raw_line or not raw_line.endswith(b"\n"):
                    break
                parsed = self._parse_line(
                    kind,
                    raw_line.decode("utf-8", errors="replace"),
                    self._audit_keys,
                )
                cursor["offset"] = file.tell()
                if parsed is None:
                    self._save_cursors()
                    continue
                event_type, data, timestamp = parsed
                digest = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:12]
                record_id = f"{digest}:{stat.st_dev}:{stat.st_ino}:{start}"
                yield {
                    "source": "linux",
                    "event_type": event_type,
                    "timestamp": timestamp,
                    "computer": self.hostname,
                    "record_id": record_id,
                    "data": data,
                }
                self._save_cursors()

    def stream(self):
        paths = [(kind, path) for kind, files in self.logs.items() for path in files]
        available = [path for _, path in paths if path.is_file()]
        if not available:
            configured = ", ".join(str(path) for _, path in paths) or "(none)"
            raise FileNotFoundError(f"No configured Linux log files are readable: {configured}")
        missing = [path for _, path in paths if not path.is_file()]
        for path in missing:
            log.warning("Configured Linux log file is not present: %s", path)

        while True:
            for kind, path in paths:
                if not path.is_file():
                    continue
                yield from self._read_file(kind, path)
            time.sleep(self.poll_interval)
