# Network Scanner

A command-line tool for analyzing hosts on a network using various scanning techniques including ICMP echo requests, TCP port scanning, and ARP scanning. This tool is designed for network administrators and security professionals to assess network configurations and identify potential vulnerabilities.

## Features

-   **ICMP Echo Request (Ping) Scanning**: Quickly check the availability of hosts.
-   **TCP Port Scanning**: Identify open ports and services running on a host.
-   **ARP Network Scanning**: Discover devices on a local network.
-   **Configurable Scan Types and Timeouts**: Customize scans to suit your needs.
-   **Support for Port Ranges**: Scan specific ports or entire ranges.
-   **Detailed Scan Results Output**: Get comprehensive information about each scan.

## Requirements

-   **Python 3.8 or higher**: Ensure you have the correct version of Python installed.
-   **Flask 3+**: for the dashboard
-   **Scapy 2.5.0+** and root: optional, only for raw ARP sweeps

## Installation

1. **Clone the Repository**:

```bash
git clone https://github.com/<your-github-username>/network-scanner.git
cd network-scanner
```
 Create a virtual environment

Open the terminal with Ctrl+` and run:

Windows (PowerShell):

* powershell
python -m venv .venv
.venv\Scripts\Activate.ps1

If PowerShell blocks the script, run Set-ExecutionPolicy -Scope CurrentUser RemoteSigned once, then try again.
* Linux / macOS:

bash
python3 -m venv .venv
source .venv/bin/activate
2. **Install Dependencies**:

```bash
pip install -r requirements.txt
```

## Web Dashboard

A local web UI to run scans and explore the results.

```bash
pip install -r requirements.txt
python -m dashboard            # then open http://127.0.0.1:5000
```

What you get:

-   Live progress (discovery → ports → hostnames) with a Cancel button; hosts appear as they are found
-   Summary cards, most common open ports, and a risk-level chart
-   Searchable / sortable / filterable host table; click a host for ports, service banners and risk notes
-   **Change detection**: flags new devices, vanished devices and newly opened ports versus the previous scan of the same target
-   Scan history (stored as JSON in `data/scans/`), CSV and JSON export

Works **without root** (system `ping`, TCP connect scan, OS ARP cache). Run with `sudo` and install scapy for an extra raw ARP sweep.

Safety defaults: binds to `127.0.0.1`, only private/loopback ranges can be scanned (override with `NETSCAN_ALLOW_PUBLIC=1` for networks you own), max 1024 hosts per scan, one scan at a time.

## Usage

Basic usage:

```bash
python main.py <target> [options]
```

### Examples

1. **Scan a Single Host with All Scan Types**:

```bash
python src/main.py 192.168.1.1
```

2. **Perform Only ICMP Scan**:

```bash
python src/main.py 192.168.1.1 -t icmp
```

3. **Scan Specific Ports**:

```bash
python src/main.py 192.168.1.1 -p 80,443,8080
```

4. **Scan a Port Range**:

```bash
python src/main.py 192.168.1.1 -p 1-1000
```

5. **Scan a Network Subnet**:

```bash
python src/main.py 192.168.1.0/24 -t arp
```

### Command Line Options

-   `target`: Target IP address or network (required)
-   `-t, --type`: Type of scan to perform (choices: all, icmp, tcp, arp; default: all)
-   `-p, --ports`: Ports to scan (e.g., 80,443 or 1-1000)
-   `-T, --timeout`: Timeout in seconds for each scan (default: 2)
-   `--json`: Print results as JSON

## Project Structure

```
network-scanner/
├── src/
│   ├── main.py         # Command-line interface
│   └── scanner.py      # Core scanning engine
├── dashboard/          # Flask app + static UI (python -m dashboard)
├── tests/              # Test files
├── docs/               # Documentation
├── requirements.txt    # Project dependencies
└── README.md           # Project documentation
```

## Security Considerations

-   **Intrusive Nature**: This tool performs network scanning which may be considered intrusive.
-   **Permission**: Use only on networks you have permission to scan.
-   **Network Restrictions**: Some networks may block ICMP or ARP requests.
-   **Privileges**: Running the tool requires elevated privileges.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Credits

-   **Srikanth** - web dashboard, scan engine rewrite (threaded scanning, change detection, risk rating), CLI improvements and tests.
-   **Shawn Michael A. Sudaria** - original Network-Scanner base (ARP scanning and banner).
