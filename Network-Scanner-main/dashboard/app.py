"""Flask dashboard for the network scanner."""
import csv
import io
import ipaddress
import json
import os
import platform
import threading
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, request, send_from_directory

from src.scanner import (COMMON_PORTS, MAX_HOSTS, MAX_PORTS, NetworkScanner,
                         ScanCancelled, expand_targets, is_root, local_subnet,
                         scapy_available, summarize)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("NETSCAN_DATA", os.path.join(ROOT, "data", "scans"))
ALLOW_PUBLIC = os.environ.get("NETSCAN_ALLOW_PUBLIC") == "1"
MAX_TASKS = 50_000          # hosts x ports per scan


def parse_ports(spec: str):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if not (1 <= a <= b <= 65535):
                raise ValueError("Ports must be 1-65535")
            ports.update(range(a, b + 1))
        else:
            n = int(part)
            if not 1 <= n <= 65535:
                raise ValueError("Ports must be 1-65535")
            ports.add(n)
    return sorted(ports)


def target_allowed(target: str) -> bool:
    """The dashboard only scans private/loopback ranges unless explicitly enabled."""
    if ALLOW_PUBLIC:
        return True
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        return False
    return net.is_private or net.is_loopback or net.is_link_local


class Store:
    """Finished scans as JSON files + running scans in memory."""

    def __init__(self, directory):
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        self.jobs = {}
        self.lock = threading.Lock()

    def path(self, sid):
        if not sid.isalnum():
            abort(404)
        return os.path.join(self.dir, f"{sid}.json")

    def save(self, scan):
        with open(self.path(scan["id"]), "w") as fh:
            json.dump(scan, fh)

    def load(self, sid):
        try:
            with open(self.path(sid)) as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None

    def delete(self, sid):
        try:
            os.remove(self.path(sid))
            return True
        except FileNotFoundError:
            return False

    def all_finished(self):
        out = []
        for name in os.listdir(self.dir):
            if name.endswith(".json"):
                try:
                    with open(os.path.join(self.dir, name)) as fh:
                        out.append(json.load(fh))
                except (OSError, ValueError):
                    pass
        return sorted(out, key=lambda s: s["started"], reverse=True)

    def previous_for(self, target, before):
        for s in self.all_finished():
            if s["target"] == target and s["started"] < before and s["status"] == "done":
                return s
        return None


def brief(scan):
    return {k: scan.get(k) for k in
            ("id", "target", "status", "started", "duration_s", "ports_scanned", "summary", "diff")}


def create_app():
    app = Flask(__name__, static_folder=None)
    store = Store(DATA_DIR)

    @app.before_request
    def csrf_guard():
        if request.method in ("POST", "DELETE"):
            origin = request.headers.get("Origin")
            if origin and urlparse(origin).netloc != request.host:
                abort(403)
            if request.method == "POST" and not request.is_json:
                abort(415)

    @app.get("/")
    def index():
        return send_from_directory(os.path.join(ROOT, "dashboard", "static"), "index.html")

    @app.get("/api/info")
    def info():
        return jsonify(root=is_root(), scapy=scapy_available(),
                       platform=platform.system(), suggested_target=local_subnet(),
                       common_ports=COMMON_PORTS, allow_public=ALLOW_PUBLIC,
                       max_hosts=MAX_HOSTS, max_ports=MAX_PORTS)

    # ---- run a scan in the background
    def run(sid, job, target, ports, timeout):
        def progress(phase, done, total):
            job["phase"], job["done"], job["total"] = phase, done, total

        def on_host(h):
            job["hosts"][h["ip"]] = dict(h)

        try:
            result = NetworkScanner(timeout=timeout).scan(
                target, ports, progress=progress, on_host=on_host, cancel=job["cancel"])
            job.update(result)
            prev = store.previous_for(target, job["started"])
            if prev:
                old = {h["ip"]: h for h in prev["hosts"]}
                for h in job["hosts"]:
                    h["is_new"] = h["ip"] not in old
                new_ports = {}
                for h in job["hosts"]:
                    before = {p["port"] for p in old.get(h["ip"], {}).get("open_ports", [])}
                    added = [p["port"] for p in h["open_ports"] if p["port"] not in before]
                    if h["ip"] in old and added:
                        new_ports[h["ip"]] = added
                job["diff"] = {
                    "against": prev["id"], "against_started": prev["started"],
                    "new_hosts": [h["ip"] for h in job["hosts"] if h["is_new"]],
                    "gone_hosts": sorted(set(old) - {h["ip"] for h in job["hosts"]}),
                    "new_ports": new_ports}
            job["status"] = "done"
        except ScanCancelled:
            job["status"] = "cancelled"
            job["hosts"] = sorted(list(job["hosts"].values()), key=lambda h: ipaddress.ip_address(h["ip"]))
            job["summary"] = summarize(job["hosts"], job.get("total") or 0)
        except Exception as exc:                      # surface any failure in the UI
            job["status"] = "error"
            job["error"] = str(exc)
            job["hosts"] = list(job["hosts"].values())
            job["summary"] = summarize(job["hosts"], 0)
        finally:
            job["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            store.save({k: v for k, v in job.items() if k != "cancel"})
            with store.lock:
                store.jobs.pop(sid, None)

    @app.post("/api/scans")
    def start_scan():
        body = request.get_json(silent=True) or {}
        target = str(body.get("target", "")).strip()
        try:
            hosts = expand_targets(target)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        if not target_allowed(target):
            return jsonify(error="Only private/loopback ranges can be scanned from the dashboard "
                                 "(set NETSCAN_ALLOW_PUBLIC=1 to override, and only scan what you own)."), 403
        try:
            mode = body.get("port_mode", "common")
            ports = {"none": [], "common": COMMON_PORTS,
                     "top1024": list(range(1, 1025))}.get(mode)
            if ports is None:
                ports = parse_ports(str(body.get("ports", "")))
            timeout = float(body.get("timeout", 1))
            if not 0.2 <= timeout <= 10:
                raise ValueError("Timeout must be between 0.2 and 10 seconds")
        except ValueError as exc:
            return jsonify(error=f"Invalid options: {exc}"), 400
        if len(ports) > MAX_PORTS or len(ports) * len(hosts) > MAX_TASKS:
            return jsonify(error=f"Too many probes (max {MAX_TASKS}); narrow the range or ports"), 400
        with store.lock:
            if any(j["status"] == "running" for j in store.jobs.values()):
                return jsonify(error="A scan is already running"), 409
            sid = uuid.uuid4().hex[:12]
            job = {"id": sid, "target": target, "status": "running",
                   "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "phase": "discovery", "done": 0, "total": len(hosts),
                   "ports_scanned": len(ports), "hosts": {}, "cancel": threading.Event()}
            store.jobs[sid] = job
        threading.Thread(target=run, args=(sid, job, target, ports, timeout), daemon=True).start()
        return jsonify(id=sid), 202

    def view(sid):
        job = store.jobs.get(sid)
        if job:
            raw = job["hosts"]
            raw = list(raw.values()) if isinstance(raw, dict) else list(raw)
            hosts = sorted(raw, key=lambda h: ipaddress.ip_address(h["ip"]))
            v = {k: v for k, v in job.items() if k not in ("cancel", "hosts")}
            v["hosts"] = hosts
            v["summary"] = summarize(hosts, job["total"] if job["phase"] == "discovery" else 0)
            return v
        return store.load(sid)

    @app.get("/api/scans")
    def list_scans():
        running = [brief(view(s)) for s in list(store.jobs)]
        return jsonify([s for s in running if s["id"]] + [brief(s) for s in store.all_finished()])

    @app.get("/api/scans/<sid>")
    def get_scan(sid):
        s = view(sid)
        return jsonify(s) if s else (jsonify(error="not found"), 404)

    @app.post("/api/scans/<sid>/cancel")
    def cancel(sid):
        job = store.jobs.get(sid)
        if not job:
            return jsonify(error="not running"), 404
        job["cancel"].set()
        return jsonify(ok=True)

    @app.delete("/api/scans/<sid>")
    def delete(sid):
        return (jsonify(ok=True) if store.delete(sid) else (jsonify(error="not found"), 404))

    @app.get("/api/scans/<sid>/export.<fmt>")
    def export(sid, fmt):
        s = view(sid)
        if not s:
            abort(404)
        if fmt == "json":
            return Response(json.dumps(s, indent=2), mimetype="application/json",
                            headers={"Content-Disposition": f"attachment; filename=scan-{sid}.json"})
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["ip", "hostname", "mac", "status", "latency_ms", "risk", "open_ports"])
            for h in s["hosts"]:
                # prefix risky leading characters so spreadsheets don't run hostile hostnames as formulas
                safe = lambda v: ("'" + v) if v[:1] in "=+-@" else v
                w.writerow([h["ip"], safe(h["hostname"]), h["mac"], h["status"], h["latency_ms"],
                            h["risk"], " ".join(f'{p["port"]}/{p["service"]}' for p in h["open_ports"])])
            return Response(buf.getvalue(), mimetype="text/csv",
                            headers={"Content-Disposition": f"attachment; filename=scan-{sid}.csv"})
        abort(404)

    return app
