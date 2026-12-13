# SafeBlock — A Trial Room for Firewall Rules

**SafeBlock** helps small labs and offices avoid locking out genuine users when blocking suspicious network traffic. Instead of blindly applying a firewall rule, SafeBlock flags suspicious traffic, proposes a blocking rule, and **replays recorded normal office/lab traffic** against that rule in a **Trial Room** so non-experts can clearly see what would break before choosing to **Approve**, **Reject**, or **Undo** it.

## Key Features

- **Suspicious Traffic Detection & Rule Suggestions**: Ingests CIC-IDS2017 CSV flow logs (via **Pandas**) and `.pcap`/`.pcapng` packet captures (via **Scapy**), flags attacks (PortScan, Brute Force, DDoS/SYN Flood), and suggests blocking rules.
- **Firewall Rule Trial Room**: Replays recorded benign traffic from **SQLite** against any suggested or custom rule (supporting exact IPs, CIDR subnets, ports, port ranges, and protocols) to calculate an impact score (`SAFE`, `CAUTION`, `HIGH_RISK`) and list affected services and hosts in plain English.
- **Safer Scope Recommendations**: When a broad rule (such as blocking an entire shared host IP or a common web port) would disrupt genuine users, SafeBlock automatically suggests and tests a narrower, safer rule.
- **Approve, Reject, and One-Click Undo**: Every rule decision and trial simulation is persisted in SQLite with a full audit log so applied rules can be undone anytime.
- **Built-in Sample Datasets**: Ships with a CIC-IDS2017-schema office/lab sample CSV and a Scapy-generated `.pcap` capture so you can test the entire workflow immediately.

## Tech Stack

- **Language**: Python
- **Web App**: Flask, HTML, CSS
- **Traffic Handling**: Pandas, Scapy
- **Database**: SQLite
- **Test Data**: CIC-IDS2017 (plus Scapy PCAP captures)
- **Version Control**: Git, GitHub

## Project Structure

```text
safeblock/
├── app.py                  # Flask application & routes
├── config.py               # App configuration & port/service mappings
├── requirements.txt        # Python dependencies
├── safeblock/
│   ├── db.py               # SQLite schema, queries & audit log
│   ├── traffic_loader.py   # Pandas CIC-IDS2017 CSV & Scapy PCAP ingestion
│   ├── detector.py         # Suspicious flow analysis & rule suggester
│   ├── replay_engine.py    # Trial Room normal-traffic replay simulator
│   └── sample_data.py      # Generates sample CIC-IDS2017 CSV & Scapy PCAP
├── templates/              # HTML templates (Dashboard, Trial Room, Traffic, History)
├── static/style.css        # Clean responsive UI styles
└── tests/                  # Pytest unit & integration tests
```

## Quick Start

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run SafeBlock**:
   ```bash
   python app.py
   ```
   Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser. On first launch, SafeBlock automatically loads the bundled CIC-IDS2017 office/lab sample dataset into SQLite and pre-populates the Trial Room.

3. **Run automated tests**:
   ```bash
   python -m pytest -v
   ```

## Using Your Own CIC-IDS2017 CSV or PCAP Files

1. Open **Traffic & Datasets** (`/traffic`) in the web UI.
2. Upload any CIC-IDS2017 `.csv` file (both *TrafficLabelling* CSVs with IP columns and *MachineLearningCVE* CSVs are supported) or any `.pcap`/`.pcapng` capture.
3. Check **"Treat all flows in this file as recorded normal baseline traffic"** when uploading clean office baseline captures used for Trial Room replay.
