import json

import pytest

import linux_collector
from linux_collector import LinuxLogCollector


def test_parses_apache_access_and_auth_failure() -> None:
    access = LinuxLogCollector._parse_line(
        "apache_access",
        '203.0.113.8 - alice [29/Nov/2026:00:10:11 +0000] "GET /login HTTP/1.1" '
        '401 123 "-" "curl/8.0"',
    )
    auth = LinuxLogCollector._parse_line(
        "auth",
        "Nov 29 00:10:11 web01 sshd[123]: Failed password for invalid user guest",
    )

    assert access is not None
    assert access[0] == "web_access"
    assert access[1]["method"] == "GET"
    assert access[1]["path"] == "/login"
    assert access[1]["status"] == 401
    assert auth is not None
    assert auth[0] == "authentication_failure"


def test_parses_auditd_exec_records() -> None:
    parsed = LinuxLogCollector._parse_line(
        "auditd",
        'type=SYSCALL msg=audit(1732839011.123:42): arch=c000003e syscall=59 '
        'success=yes pid=123 ppid=1 comm="sh" exe="/usr/bin/sh" key="edr_exec"',
    )

    assert parsed is not None
    assert parsed[0] == "process_create"
    assert parsed[1]["fields"]["exe"] == "/usr/bin/sh"
    assert parsed[1]["audit_key"] == "edr_exec"


def test_correlates_auditd_path_records_with_watched_file_rules() -> None:
    audit_keys = {}
    LinuxLogCollector._parse_line(
        "auditd",
        'type=SYSCALL msg=audit(1732839011.123:42): arch=c000003e syscall=257 '
        'success=yes pid=123 key="edr_apache"',
        audit_keys,
    )
    parsed = LinuxLogCollector._parse_line(
        "auditd",
        'type=PATH msg=audit(1732839011.123:42): item=0 name="/etc/apache2/site.conf" '
        'inode=123 nametype=CREATE',
        audit_keys,
    )

    assert parsed is not None
    assert parsed[0] == "file_activity"
    assert parsed[1]["fields"]["name"] == "/etc/apache2/site.conf"
    assert parsed[1]["audit_key"] == "edr_apache"


def test_cursor_advances_only_after_event_is_yielded(tmp_path, monkeypatch) -> None:
    log_file = tmp_path / "access.log"
    log_file.write_text("existing log entry\n", encoding="utf-8")
    cursor_file = tmp_path / "cursor.json"
    collector = LinuxLogCollector(
        {"apache_access": [str(log_file)]},
        str(cursor_file),
        poll_interval=0.1,
    )

    def stop_polling(_interval):
        raise RuntimeError("stop")

    monkeypatch.setattr(linux_collector.time, "sleep", stop_polling)
    stream = collector.stream()
    with pytest.raises(RuntimeError, match="stop"):
        next(stream)
    cursor = json.loads(cursor_file.read_text(encoding="utf-8"))
    assert next(iter(cursor["files"].values()))["offset"] == log_file.stat().st_size

    log_file.write_text(
        log_file.read_text(encoding="utf-8")
        + '203.0.113.8 - - [29/Nov/2026:00:10:11 +0000] "GET / HTTP/1.1" 200 3 "-" "test"\n',
        encoding="utf-8",
    )
    stream = collector.stream()
    event = next(stream)
    assert event["source"] == "linux"
    assert event["event_type"] == "web_access"
    with pytest.raises(RuntimeError, match="stop"):
        next(stream)
    stream.close()
