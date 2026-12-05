"""Offline, deterministic tests (only talk to 127.0.0.1)."""
import socket
import threading

import pytest

from src.scanner import NetworkScanner, ScanCancelled, expand_targets, host_risk, summarize


@pytest.fixture
def scanner():
    return NetworkScanner(timeout=1)


@pytest.fixture
def listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
                c.sendall(b"SSH-2.0-Test\r\n")
                c.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_tcp_scan_open_and_closed(scanner, listener):
    res = scanner.tcp_scan("127.0.0.1", [listener, closed_port()])
    assert sorted(res.values()) == ["closed", "open"]


def test_full_scan_structure(scanner, listener):
    r = scanner.scan("127.0.0.1", [listener])
    assert r["summary"]["hosts_up"] == 1
    host = r["hosts"][0]
    assert host["open_ports"][0]["port"] == listener
    assert host["open_ports"][0]["banner"].startswith("SSH-2.0")


def test_progress_and_on_host_callbacks(scanner, listener):
    phases, seen = set(), []
    scanner.scan("127.0.0.1", [listener],
                 progress=lambda p, d, t: phases.add(p), on_host=seen.append)
    assert {"discovery", "ports", "names"} <= phases and seen


def test_cancel(scanner):
    ev = threading.Event()
    ev.set()
    with pytest.raises(ScanCancelled):
        scanner.scan("127.0.0.0/28", [80], cancel=ev)


def test_expand_targets():
    assert expand_targets("10.0.0.5") == ["10.0.0.5"]
    assert len(expand_targets("10.0.0.0/24")) == 254
    with pytest.raises(ValueError):
        expand_targets("10.0.0.0/8")
    with pytest.raises(ValueError):
        expand_targets("not-an-ip")


def test_risk_rating():
    assert host_risk([]) == "none"
    assert host_risk([{"risk": "low"}, {"risk": "high"}]) == "high"


def test_summarize():
    hosts = [{"risk": "high", "open_ports": [{"port": 445, "service": "smb"}]},
             {"risk": "none", "open_ports": []}]
    s = summarize(hosts, 254)
    assert s["hosts_up"] == 2 and s["open_ports"] == 1
    assert s["top_ports"][0]["port"] == 445


def test_validation(scanner):
    assert scanner.validate_ip("192.168.1.1") and not scanner.validate_ip("256.1.1.1")
    assert scanner.validate_network("192.168.1.0/24") and not scanner.validate_network("256.0.0.0/24")
