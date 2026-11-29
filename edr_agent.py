"""Cross-platform EDR agent entry point."""
import argparse
import logging
import os
import platform
import signal
import socket
import sys

import yaml

from sender import Sender
from sysmon_collector import SysmonCollector
from linux_collector import LinuxLogCollector
from event_filter import EventFilter
from response_worker import ResponseWorker


def setup_logging(cfg):
    level = getattr(logging, cfg.get("level", "INFO").upper(), logging.INFO)
    handlers = [logging.StreamHandler(sys.stdout)]
    if cfg.get("file"):
        handlers.append(logging.FileHandler(cfg["file"], encoding="utf-8"))
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main():
    ap = argparse.ArgumentParser(description="EDR Agent - Nhóm A19")
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args()

    cfg = load_config(args.config)
    setup_logging(cfg.get("logging", {}))
    log = logging.getLogger("edr.main")

    agent_id = cfg["agent"].get("agent_id") or socket.gethostname()
    log.info("Khởi động EDR Agent | agent_id=%s", agent_id)

    s = cfg["sender"]
    st = cfg["storage"]
    agent_key = os.environ.get("XDR_AGENT_KEY") or cfg["agent"].get("agent_key")
    if not agent_key:
        log.error("Set XDR_AGENT_KEY or configure agent.agent_key before starting.")
        sys.exit(1)

    sender = Sender(
        url=s["url"], agent_id=agent_id, agent_key=agent_key,
        queue_file=st["queue_file"], batch_size=s["batch_size"],
        flush_interval=s["flush_interval"], max_retries=s["max_retries"],
        timeout=s["timeout"], max_spool_mb=s.get("max_spool_mb", 1024),
    )
    sender.start()
    response_worker = ResponseWorker(
        ingest_url=s["url"], agent_id=agent_id, agent_key=agent_key,
        host_id=socket.gethostname(), interval=cfg.get("response", {}).get("poll_interval", 5),
        linux_isolation_allowlist=cfg.get("response", {}).get("linux", {}).get("isolation_allowlist", []),
    )
    response_worker.start()

    c = cfg["collector"]
    event_filter = EventFilter(cfg.get("filters", {}))
    operating_system = platform.system()
    if operating_system == "Windows":
        collector = SysmonCollector(
            channel=c["channel"], event_ids=c["event_ids"],
            bookmark_file=st["bookmark_file"], poll_interval=c["poll_interval"],
        )
    elif operating_system == "Linux":
        linux = c.get("linux", {})
        collector = LinuxLogCollector(
            logs=linux.get("logs", {}),
            cursor_file=st.get("linux_cursor_file", "linux-cursor.json"),
            poll_interval=linux.get("poll_interval", c.get("poll_interval", 1)),
        )
    else:
        log.error("Unsupported operating system: %s", operating_system)
        sender.stop()
        response_worker.stop()
        sys.exit(1)

    # Thoát êm khi Ctrl+C
    def _graceful(_sig, _frm):
        log.info("Nhận tín hiệu dừng, flush dữ liệu còn lại...")
        response_worker.stop()
        sender.stop()
        sys.exit(0)
    signal.signal(signal.SIGINT, _graceful)
    signal.signal(signal.SIGTERM, _graceful)

    count = 0
    filtered = 0
    try:
        for event in collector.stream():
            if not event_filter.should_send(event):
                filtered += 1
                if filtered % 100 == 0:
                    log.info("ÄÃ£ loáº¡i %s event theo filter.", filtered)
                continue
            sender.enqueue(event)
            count += 1
            if count % 50 == 0:
                log.info("Đã thu thập %s sự kiện.", count)
    except Exception as ex:
        log.exception("Collector dừng bất thường: %s", ex)
        response_worker.stop()
        sender.stop()
        sys.exit(1)


if __name__ == "__main__":
    main()
