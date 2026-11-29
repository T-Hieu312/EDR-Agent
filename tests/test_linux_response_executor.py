import pytest

from linux_response_executor import _isolation_rules, _kill_process


def test_isolation_requires_an_administrator_allowlist() -> None:
    with pytest.raises(ValueError, match="isolation_allowlist"):
        _isolation_rules("http://xdr.example:8000", [])


def test_isolation_rejects_a_default_route_allowlist() -> None:
    with pytest.raises(ValueError, match="default route"):
        _isolation_rules("http://xdr.example:8000", ["0.0.0.0/0"])


def test_killing_process_requires_root(monkeypatch) -> None:
    monkeypatch.setattr("linux_response_executor.os.geteuid", lambda: 1000, raising=False)

    with pytest.raises(PermissionError, match="root"):
        _kill_process({"process_id": 123})


def test_isolation_rules_allow_admin_and_xdr(monkeypatch) -> None:
    monkeypatch.setattr(
        "linux_response_executor.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("192.0.2.10", 8000)),
            (10, 1, 6, "", ("2001:db8::10", 8000, 0, 0)),
        ],
    )

    rules = _isolation_rules("http://xdr.example:8000", ["198.51.100.0/24", "2001:db8::5"])

    assert "policy drop" in rules
    assert "ip saddr 198.51.100.0/24 accept" in rules
    assert "ip6 daddr 2001:db8::5/128 accept" in rules
    assert "ip daddr 192.0.2.10 tcp dport 8000 accept" in rules
    assert "ip6 daddr 2001:db8::10 tcp dport 8000 accept" in rules
