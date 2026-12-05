import json
import socket
import time

import pytest

import dashboard.app as dash


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(dash, "DATA_DIR", str(tmp_path))
    return dash.create_app().test_client()


def wait(client, sid):
    for _ in range(100):
        s = client.get(f"/api/scans/{sid}").get_json()
        if s["status"] != "running":
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_rejects_public_and_bad_targets(client):
    assert client.post("/api/scans", json={"target": "8.8.8.8"}).status_code == 403
    assert client.post("/api/scans", json={"target": "nope"}).status_code == 400
    assert client.post("/api/scans", json={"target": "10.0.0.0/8"}).status_code == 400


def test_csrf_guard(client):
    r = client.post("/api/scans", json={"target": "127.0.0.1"}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    assert client.post("/api/scans", data="target=127.0.0.1").status_code == 415


def test_scan_history_diff_and_export(client):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    body = {"target": "127.0.0.1", "port_mode": "custom", "ports": str(port), "timeout": 0.5}
    first = wait(client, client.post("/api/scans", json=body).get_json()["id"])
    assert first["status"] == "done" and first["hosts"][0]["open_ports"][0]["port"] == port
    time.sleep(1.1)       # started timestamps have 1s resolution
    second = wait(client, client.post("/api/scans", json=body).get_json()["id"])
    assert second["diff"]["new_hosts"] == []
    assert len(client.get("/api/scans").get_json()) == 2
    assert "127.0.0.1" in client.get(f"/api/scans/{second['id']}/export.csv").get_data(as_text=True)
    assert client.delete(f"/api/scans/{second['id']}").status_code == 200
    srv.close()


def test_csv_formula_injection_is_neutralised(client, tmp_path):
    scan = {"id": "abc123", "target": "x", "status": "done", "started": "2026-01-01T00:00:00+00:00",
            "hosts": [{"ip": "10.0.0.1", "hostname": "=HYPERLINK(\"http://evil\")", "mac": "", "status": "up",
                       "latency_ms": None, "risk": "none", "open_ports": []}]}
    (tmp_path / "abc123.json").write_text(json.dumps(scan))
    assert "'=HYPERLINK" in client.get("/api/scans/abc123/export.csv").get_data(as_text=True)
