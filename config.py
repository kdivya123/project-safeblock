"""Configuration settings for SafeBlock."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
SAMPLES_DIR = DATA_DIR / "samples"
UPLOADS_DIR = DATA_DIR / "uploads"
DATABASE_PATH = Path(os.environ.get("SAFEBLOCK_DB_PATH", DATA_DIR / "safeblock.db"))

SECRET_KEY = os.environ.get("SAFEBLOCK_SECRET_KEY", "safeblock-local-trial-room-key")
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB max CSV / PCAP upload

# Human-friendly port/service mapping for non-expert explanations
PORT_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH (Remote Admin)",
    23: "Telnet",
    25: "SMTP (Email)",
    53: "DNS (Domain Lookup)",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP (Web)",
    110: "POP3 (Email)",
    123: "NTP (Time Sync)",
    143: "IMAP (Email)",
    443: "HTTPS (Secure Web)",
    445: "SMB (Shared Files/Printers)",
    587: "SMTP (Mail Submission)",
    993: "IMAPS (Secure Email)",
    1433: "MSSQL Database",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL Database",
    5900: "VNC (Screen Sharing)",
    6379: "Redis",
    8080: "HTTP Alt / Internal Web App",
    8443: "HTTPS Alt / Lab Portal",
}

CRITICAL_OFFICE_PORTS = {53, 80, 443, 445, 22, 3389, 5432, 3306}
