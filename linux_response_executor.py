"""Execute reviewed response commands on Linux using psutil and dedicated nftables tables."""
import ipaddress
import os
import shutil
import socket
import subprocess
from urllib.parse import urlparse

import psutil

BLOCK_TABLE = "datn_edr_block"
ISOLATION_TABLE = "datn_edr_isolation"


def _require_root() -> None:
    if getattr(os, "geteuid", lambda: None)() != 0:
        raise PermissionError("Linux response actions require root privileges")


def _nft(script: str) -> None:
    executable = shutil.which("nft")
    if not executable:
        raise RuntimeError("nft command not found; install nftables before using Linux response actions")
    result = subprocess.run(
        [executable, "-f", "-"],
        input=script,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "nftables command failed").strip())


def _table_exists(name: str) -> bool:
    executable = shutil.which("nft")
    if not executable:
        raise RuntimeError("nft command not found; install nftables before using Linux response actions")
    result = subprocess.run(
        [executable, "list", "table", "inet", name],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return result.returncode == 0


def _kill_process(target: dict) -> str:
    _require_root()
    pid = int(target["process_id"])
    if pid <= 1 or pid == os.getpid():
        raise ValueError(f"Refusing to terminate protected PID {pid}")
    process = psutil.Process(pid)
    process.terminate()
    process.wait(timeout=5)
    return f"Terminated process PID {pid}"


def _block_ip(target: dict) -> str:
    _require_root()
    address = ipaddress.ip_address(str(target["ip_address"]))
    if address.is_multicast or address.is_unspecified:
        raise ValueError("Multicast and unspecified addresses cannot be blocked")
    family = "ip" if address.version == 4 else "ip6"
    value = str(address)
    exists = _table_exists(BLOCK_TABLE)
    if exists:
        executable = shutil.which("nft")
        listed = subprocess.run(
            [executable, "list", "table", "inet", BLOCK_TABLE],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout
        if value in listed:
            return f"Address {value} is already blocked by the EDR nftables table"
        script = (
            f"add rule inet {BLOCK_TABLE} input {family} saddr {value} drop\n"
            f"add rule inet {BLOCK_TABLE} output {family} daddr {value} drop\n"
        )
    else:
        script = (
            f"add table inet {BLOCK_TABLE}\n"
            f"add chain inet {BLOCK_TABLE} input {{ type filter hook input priority -10; policy accept; }}\n"
            f"add chain inet {BLOCK_TABLE} output {{ type filter hook output priority -10; policy accept; }}\n"
            f"add rule inet {BLOCK_TABLE} input {family} saddr {value} drop\n"
            f"add rule inet {BLOCK_TABLE} output {family} daddr {value} drop\n"
        )
    _nft(script)
    return f"Blocked {value} inbound and outbound with nftables"


def _isolation_rules(xdr_endpoint: str, allowlist: list[str]) -> str:
    networks = []
    for value in allowlist:
        network = ipaddress.ip_network(str(value), strict=False)
        if network.prefixlen == 0:
            raise ValueError("Linux isolation allowlist must not include a default route")
        if network not in networks:
            networks.append(network)
    if not networks:
        raise ValueError(
            "Linux isolation requires response.linux.isolation_allowlist with the administrator IP/CIDR"
        )

    parsed = urlparse(xdr_endpoint)
    if not parsed.hostname:
        raise ValueError("A valid XDR URL is required to preserve agent connectivity during isolation")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    xdr_addresses = sorted({
        ipaddress.ip_address(item[4][0])
        for item in socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    }, key=lambda address: (address.version, int(address)))
    if not xdr_addresses:
        raise RuntimeError(f"Could not resolve XDR host {parsed.hostname}")

    lines = [
        f"add table inet {ISOLATION_TABLE}",
        f"add chain inet {ISOLATION_TABLE} input {{ type filter hook input priority -10; policy drop; }}",
        f"add chain inet {ISOLATION_TABLE} output {{ type filter hook output priority -10; policy drop; }}",
        f"add rule inet {ISOLATION_TABLE} input iifname lo accept",
        f"add rule inet {ISOLATION_TABLE} output oifname lo accept",
        f"add rule inet {ISOLATION_TABLE} input ct state established,related accept",
        f"add rule inet {ISOLATION_TABLE} output ct state established,related accept",
    ]
    for network in networks:
        family = "ip" if network.version == 4 else "ip6"
        lines.append(f"add rule inet {ISOLATION_TABLE} input {family} saddr {network.with_prefixlen} accept")
        lines.append(f"add rule inet {ISOLATION_TABLE} output {family} daddr {network.with_prefixlen} accept")
    for address in xdr_addresses:
        family = "ip" if address.version == 4 else "ip6"
        lines.append(
            f"add rule inet {ISOLATION_TABLE} output {family} daddr {address} "
            f"tcp dport {port} accept"
        )
    return "\n".join(lines) + "\n"


def _isolate_host(target: dict, xdr_endpoint: str, allowlist: list[str]) -> str:
    _require_root()
    if target.get("operation") == "restore":
        if not _table_exists(ISOLATION_TABLE):
            raise RuntimeError("No EDR Linux isolation rules were found to restore")
        _nft(f"delete table inet {ISOLATION_TABLE}\n")
        return "Removed the dedicated EDR nftables isolation table"
    if _table_exists(ISOLATION_TABLE):
        raise RuntimeError("EDR Linux isolation is already active; restore it before requesting isolation again")
    _nft(_isolation_rules(xdr_endpoint, allowlist))
    return "Isolated host; loopback, established connections, allowlisted IPs, and XDR access remain allowed"


def execute(command: dict, xdr_endpoint: str, allowlist: list[str] | None = None) -> str:
    action, target = command["action"], command["target"]
    if action == "kill_process":
        return _kill_process(target)
    if action == "block_ip":
        return _block_ip(target)
    if action == "isolate_host":
        return _isolate_host(target, xdr_endpoint, allowlist or [])
    raise ValueError(f"Unsupported Linux response action: {action}")
