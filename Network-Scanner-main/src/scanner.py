"""Core scanning engine.

Works in two modes:
  * unprivileged: system ``ping``, TCP connect scans and the OS neighbour (ARP)
    table. No root needed, which is what the dashboard uses by default.
  * privileged:  additionally uses scapy for raw ARP / SYN style scanning.

``scapy`` is imported lazily so the tool still runs when it is not installed.
"""
import errno
import ipaddress
import os
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

MAX_HOSTS = 1024          # refuse anything bigger than a /22
MAX_PORTS = 1024

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
                8443, 27017]

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb",
}

# port -> (risk level, why it matters)
RISKY_PORTS = {
    21: ("high", "FTP sends credentials in clear text"),
    23: ("high", "Telnet is unencrypted"),
    135: ("high", "Windows RPC exposed"),
    139: ("high", "NetBIOS exposed"),
    445: ("high", "SMB exposed (common ransomware vector)"),
    3389: ("high", "RDP exposed"),
    5900: ("high", "VNC remote desktop exposed"),
    6379: ("high", "Redis is often unauthenticated"),
    27017: ("high", "MongoDB is often unauthenticated"),
    111: ("medium", "rpcbind exposed"),
    1433: ("medium", "Database reachable from the network"),
    3306: ("medium", "Database reachable from the network"),
    5432: ("medium", "Database reachable from the network"),
}
RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
HTTP_PORTS = {80, 8000, 8080}


class ScanCancelled(Exception):
    pass


def is_root() -> bool:
    try:
        if hasattr(os, "geteuid"):
            return os.geteuid() == 0
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore
    except Exception:
        return False


def scapy_available() -> bool:
    try:
        import scapy.all  # noqa: F401
        return True
    except Exception:
        return False


def _norm_mac(mac: str) -> str:
    parts = re.split(r"[:-]", mac.lower())
    return ":".join(p.zfill(2) for p in parts)


def read_arp_table() -> Dict[str, str]:
    """IP -> MAC from the OS neighbour cache (no privileges needed)."""
    table: Dict[str, str] = {}
    try:
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as fh:
                for line in fh.read().splitlines()[1:]:
                    p = line.split()
                    if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                        table[p[0]] = p[3].lower()
        else:
            out = subprocess.run(["arp", "-a"], capture_output=True,
                                 text=True, timeout=5).stdout
            for m in re.finditer(
                    r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?"
                    r"([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", out):
                table[m.group(1)] = _norm_mac(m.group(2))
    except Exception:
        pass
    return table


def local_subnet() -> Optional[str]:
    """Best guess of the machine's own /24, used to pre-fill the dashboard."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))   # no packet is actually sent
        ip = s.getsockname()[0]
        s.close()
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except Exception:
        return None


def expand_targets(target: str, max_hosts: int = MAX_HOSTS) -> List[str]:
    """'192.168.1.0/24' or '192.168.1.5' -> list of host IPs."""
    target = target.strip()
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        pass
    net = ipaddress.ip_network(target, strict=False)
    if net.version != 4:
        raise ValueError("Only IPv4 targets are supported")
    if net.num_addresses > max_hosts + 2:
        raise ValueError(f"Network too large (max {max_hosts} hosts, use /22 or smaller)")
    hosts = [str(h) for h in net.hosts()]
    return hosts or [str(net.network_address)]


def host_risk(open_ports: List[dict]) -> str:
    if not open_ports:
        return "none"
    return max((p["risk"] for p in open_ports), key=lambda r: RISK_ORDER[r])


class NetworkScanner:
    def __init__(self, timeout: int = 2, workers: int = 64):
        self.timeout = timeout
        self.workers = workers

    # ------------------------------------------------------------ validation
    def validate_ip(self, ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    def validate_network(self, network: str) -> bool:
        try:
            ipaddress.ip_network(network, strict=False)
            return True
        except ValueError:
            return False

    # ------------------------------------------------------------- discovery
    def _ping_cmd(self, ip: str) -> List[str]:
        system = platform.system().lower()
        t = max(1, int(self.timeout))
        if system == "windows":
            return ["ping", "-n", "1", "-w", str(t * 1000), ip]
        if system == "darwin":
            return ["ping", "-c", "1", "-W", str(t * 1000), ip]
        return ["ping", "-c", "1", "-W", str(t), ip]

    def ping(self, ip: str) -> Optional[float]:
        """Latency in ms if the host answers an ICMP echo, else None.
        Uses the system ping binary so no root is required."""
        try:
            res = subprocess.run(self._ping_cmd(ip), capture_output=True,
                                 text=True, timeout=self.timeout + 2)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        if res.returncode != 0:
            return None
        m = re.search(r"time[=<]\s*([\d.]+)", res.stdout)
        return float(m.group(1)) if m else 0.0

    def icmp_scan(self, target: str) -> bool:
        return self.ping(target) is not None

    def _tcp_alive(self, ip: str) -> bool:
        """For hosts that block ping: a SYN-ACK *or* a RST proves it is up."""
        refused = {errno.ECONNREFUSED, 61, 10061}
        for port in (80, 443, 22, 445):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(min(self.timeout, 1))
            try:
                rc = s.connect_ex((ip, port))
                if rc == 0 or rc in refused:
                    return True
            except OSError:
                pass
            finally:
                s.close()
        return False

    def arp_scan(self, network: str) -> List[Dict[str, str]]:
        """Raw ARP sweep (needs root + scapy). Returns [] if unavailable."""
        if not (is_root() and scapy_available()):
            return []
        try:
            from scapy.all import ARP, Ether, srp
            if "/" not in network:
                network = f"{network}/24"
            ipaddress.ip_network(network, strict=False)
            ans = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network),
                      timeout=self.timeout, verbose=0)[0]
            return [{"ip": r.psrc, "mac": r.hwsrc} for _, r in ans]
        except Exception as exc:
            print(f"Error during ARP scan: {exc}")
            return []

    # ------------------------------------------------------------ port scan
    def _probe_port(self, ip: str, port: int, grab_banner: bool = True) -> dict:
        refused = {errno.ECONNREFUSED, 61, 10061}
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        state, banner = "filtered", ""
        try:
            rc = s.connect_ex((ip, port))
            if rc == 0:
                state = "open"
                if grab_banner:
                    banner = self._grab_banner(s, port)
            elif rc in refused:
                state = "closed"
        except OSError:
            state = "filtered"
        finally:
            s.close()
        return {"port": port, "state": state, "banner": banner}

    @staticmethod
    def _grab_banner(sock: socket.socket, port: int) -> str:
        try:
            sock.settimeout(1)
            if port in HTTP_PORTS:
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(512).decode("utf-8", "replace")
            if port in HTTP_PORTS:
                m = re.search(r"(?im)^server:\s*(.+)$", data)
                return (m.group(1).strip() if m else data.splitlines()[0])[:120]
            return data.strip().splitlines()[0][:120] if data.strip() else ""
        except Exception:
            return ""

    def tcp_scan(self, target: str, ports: List[int]) -> Dict[int, str]:
        """Threaded TCP connect scan -> {port: open|closed|filtered}."""
        with ThreadPoolExecutor(self.workers) as ex:
            res = list(ex.map(lambda p: self._probe_port(target, p, False), ports))
        return {r["port"]: r["state"] for r in res}

    def _resolve(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""

    # --------------------------------------------------------- full scan
    def scan(self, target: str, ports: Optional[List[int]] = None,
             progress: Optional[Callable[[str, int, int], None]] = None,
             on_host: Optional[Callable[[dict], None]] = None,
             cancel: Optional[threading.Event] = None) -> dict:
        """Discover hosts, scan ports, resolve names. Returns a dashboard-ready dict.

        progress(phase, done, total) and on_host(host_dict) are optional callbacks.
        """
        ips = expand_targets(target)
        ports = sorted(set(ports or []))
        if len(ports) > MAX_PORTS:
            raise ValueError(f"Too many ports (max {MAX_PORTS})")
        progress = progress or (lambda *a: None)
        on_host = on_host or (lambda h: None)
        cancel = cancel or threading.Event()
        started = time.time()
        started_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        hosts: Dict[str, dict] = {}

        def check_cancel():
            if cancel.is_set():
                raise ScanCancelled()

        def new_host(ip, method, latency=None):
            return {"ip": ip, "status": "up", "method": method,
                    "latency_ms": latency, "mac": "", "hostname": "",
                    "open_ports": [], "risk": "none", "is_new": False}

        # ---- phase 1: host discovery
        def discover(ip):
            lat = self.ping(ip)
            if lat is not None:
                return ip, "icmp", lat
            if self._tcp_alive(ip):
                return ip, "tcp", None
            return ip, None, None

        ex = ThreadPoolExecutor(self.workers)
        try:
            futs = [ex.submit(discover, ip) for ip in ips]
            for i, f in enumerate(as_completed(futs), 1):
                check_cancel()
                ip, method, lat = f.result()
                if method:
                    hosts[ip] = new_host(ip, method, lat)
                    on_host(hosts[ip])
                progress("discovery", i, len(ips))

            arp_table = read_arp_table()
            if len(ips) > 1:
                for entry in self.arp_scan(target):        # root + scapy only
                    arp_table.setdefault(entry["ip"], entry["mac"])
            for ip in ips:
                if ip in arp_table and ip not in hosts:
                    hosts[ip] = new_host(ip, "arp")
                if ip in hosts:
                    hosts[ip]["mac"] = arp_table.get(ip, "")
                    on_host(hosts[ip])

            # ---- phase 2: port scan (flat task pool across all hosts)
            if ports and hosts:
                tasks = [(ip, p) for ip in hosts for p in ports]
                remaining = {ip: len(ports) for ip in hosts}
                futs = {ex.submit(self._probe_port, ip, p): (ip, p) for ip, p in tasks}
                for i, f in enumerate(as_completed(futs), 1):
                    check_cancel()
                    ip, _ = futs[f]
                    r = f.result()
                    if r["state"] == "open":
                        risk, note = RISKY_PORTS.get(r["port"], ("low", ""))
                        hosts[ip]["open_ports"].append({
                            "port": r["port"],
                            "service": SERVICES.get(r["port"], "unknown"),
                            "banner": r["banner"], "risk": risk, "note": note})
                    remaining[ip] -= 1
                    if remaining[ip] == 0:
                        h = hosts[ip]
                        h["open_ports"].sort(key=lambda x: x["port"])
                        h["risk"] = host_risk(h["open_ports"])
                        on_host(h)
                    progress("ports", i, len(tasks))

            # ---- phase 3: hostnames
            names = {ex.submit(self._resolve, ip): ip for ip in hosts}
            for i, f in enumerate(as_completed(names), 1):
                check_cancel()
                hosts[names[f]]["hostname"] = f.result()
                on_host(hosts[names[f]])
                progress("names", i, len(names))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        host_list = sorted(hosts.values(), key=lambda h: ipaddress.ip_address(h["ip"]))
        return {
            "target": target,
            "ports_scanned": len(ports),
            "started": started_iso,
            "duration_s": round(time.time() - started, 1),
            "hosts": host_list,
            "summary": summarize(host_list, len(ips)),
        }

    # ---------------------------------------- legacy API (CLI + old tests)
    def scan_network(self, target: str, scan_type: str = "all",
                     ports: Optional[List[int]] = None) -> Dict:
        results = {"icmp": None, "tcp": None, "arp": None}
        try:
            if not (self.validate_ip(target) or self.validate_network(target)):
                raise ValueError(f"Invalid IP address or network format: {target}")
            if ports and not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
                raise ValueError("Ports must be between 1 and 65535")
            if scan_type in ("all", "icmp"):
                results["icmp"] = self.icmp_scan(target) if self.validate_ip(target) \
                    else len(self.scan(target)["hosts"]) > 0
            if scan_type in ("all", "tcp"):
                if ports is None:
                    print("Warning: No ports specified for TCP scan")
                else:
                    results["tcp"] = self.tcp_scan(target, ports)
            if scan_type in ("all", "arp"):
                results["arp"] = self.arp_scan(target)
        except ValueError as exc:
            print(f"Error: {exc}")
        return results


def summarize(hosts: List[dict], scanned: int) -> dict:
    port_counts: Dict[int, int] = {}
    service_counts: Dict[str, int] = {}
    risk_counts = {"none": 0, "low": 0, "medium": 0, "high": 0}
    total_open = 0
    for h in hosts:
        risk_counts[h["risk"]] += 1
        for p in h["open_ports"]:
            total_open += 1
            port_counts[p["port"]] = port_counts.get(p["port"], 0) + 1
            service_counts[p["service"]] = service_counts.get(p["service"], 0) + 1
    top = sorted(port_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "addresses_scanned": scanned,
        "hosts_up": len(hosts),
        "open_ports": total_open,
        "risk_counts": risk_counts,
        "top_ports": [{"port": p, "service": SERVICES.get(p, "unknown"), "count": c}
                      for p, c in top],
        "services": service_counts,
    }
