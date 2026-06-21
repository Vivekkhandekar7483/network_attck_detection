"""
============================================================
PHASE 5.3 - Alert Generation Engine
============================================================
File: alert.py
Description:
    - Defines alert severity levels
    - Logs alerts to file and console
    - Sends desktop notifications (optional)
    - Maintains an in-memory alert history
    - Provides alert statistics
============================================================
"""

import os
import json
import logging
import datetime
from enum import Enum
from collections import deque
from colorama import Fore, Style, Back, init as colorama_init

colorama_init(autoreset=True)

LOGS_DIR = "logs"
os.makedirs(LOGS_DIR, exist_ok=True)

# ─────────────────────────────────────────────────────────────
# 1.  Severity Levels
# ─────────────────────────────────────────────────────────────
class Severity(Enum):
    INFO    = "INFO"
    WARNING = "WARNING"
    DANGER  = "DANGER"
    CRITICAL= "CRITICAL"


SEVERITY_COLORS = {
    Severity.INFO:     Fore.CYAN,
    Severity.WARNING:  Fore.YELLOW,
    Severity.DANGER:   Fore.RED,
    Severity.CRITICAL: Back.RED + Fore.WHITE,
}


# ─────────────────────────────────────────────────────────────
# 2.  File Logger Setup
# ─────────────────────────────────────────────────────────────
def _setup_file_logger():
    logger = logging.getLogger("DDoSAlert")
    logger.setLevel(logging.DEBUG)
    if not logger.handlers:
        fh = logging.FileHandler(
            os.path.join(LOGS_DIR, "alerts.log"),
            encoding="utf-8"
        )
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        ))
        logger.addHandler(fh)
    return logger

_file_logger = _setup_file_logger()


# ─────────────────────────────────────────────────────────────
# 3.  Alert History (thread-safe ring buffer)
# ─────────────────────────────────────────────────────────────
MAX_HISTORY = 1000
_alert_history: deque = deque(maxlen=MAX_HISTORY)

# Simple counters
_stats = {
    "total":    0,
    "info":     0,
    "warning":  0,
    "danger":   0,
    "critical": 0,
}


# ─────────────────────────────────────────────────────────────
# 4.  Core Alert Function
# ─────────────────────────────────────────────────────────────
def raise_alert(
    severity:    Severity,
    message:     str,
    source_ip:   str  = "N/A",
    dst_port:    int  = 0,
    packet_rate: float= 0.0,
    confidence:  float= 0.0,
    attack_type: str  = "Unknown",
    extra:       dict = None,
) -> dict:
    """
    Create and dispatch a DDoS/DoS alert.

    Parameters
    ----------
    severity    : Alert severity level
    message     : Human-readable alert message
    source_ip   : Source IP address of suspicious traffic
    dst_port    : Destination port being targeted
    packet_rate : Packets per second at time of alert
    confidence  : ML model confidence (0–1)
    attack_type : Type of detected attack
    extra       : Additional metadata dictionary

    Returns
    -------
    dict: The alert record
    """
    now = datetime.datetime.now()

    record = {
        "id":          _stats["total"] + 1,
        "timestamp":   now.isoformat(),
        "severity":    severity.value,
        "message":     message,
        "source_ip":   source_ip,
        "dst_port":    dst_port,
        "packet_rate": round(packet_rate, 2),
        "confidence":  round(confidence * 100, 2),
        "attack_type": attack_type,
        "extra":       extra or {},
    }

    # ── Update stats
    _stats["total"] += 1
    _stats[severity.value.lower()] += 1

    # ── Store in history
    _alert_history.appendleft(record)

    # ── Console output
    color  = SEVERITY_COLORS.get(severity, Fore.WHITE)
    prefix = f"[{severity.value}]"
    ts     = now.strftime("%H:%M:%S")

    print(
        f"\n{color}{'─'*65}\n"
        f"  {prefix} {ts}  |  {message}\n"
        f"  Source IP   : {source_ip}\n"
        f"  Port        : {dst_port}\n"
        f"  Pkt Rate    : {packet_rate:.1f} pkts/s\n"
        f"  Confidence  : {confidence*100:.1f}%\n"
        f"  Attack Type : {attack_type}\n"
        f"{'─'*65}{Style.RESET_ALL}"
    )

    # ── File log
    log_msg = (
        f"{prefix} {message} | IP={source_ip} Port={dst_port} "
        f"Rate={packet_rate:.1f} Conf={confidence*100:.1f}% Type={attack_type}"
    )
    if severity in (Severity.CRITICAL, Severity.DANGER):
        _file_logger.error(log_msg)
    elif severity == Severity.WARNING:
        _file_logger.warning(log_msg)
    else:
        _file_logger.info(log_msg)

    # ── JSON log (machine-readable)
    _append_json_log(record)

    return record


def _append_json_log(record: dict):
    """Append alert as a JSON line to alerts.jsonl"""
    path = os.path.join(LOGS_DIR, "alerts.jsonl")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


# ─────────────────────────────────────────────────────────────
# 5.  Convenience Wrappers
# ─────────────────────────────────────────────────────────────
def alert_normal(source_ip: str, confidence: float):
    raise_alert(
        Severity.INFO,
        "Normal traffic detected — no threat",
        source_ip=source_ip,
        confidence=confidence,
        attack_type="None",
    )


def alert_suspicious(source_ip: str, packet_rate: float, confidence: float):
    raise_alert(
        Severity.WARNING,
        "Suspicious traffic spike detected!",
        source_ip=source_ip,
        packet_rate=packet_rate,
        confidence=confidence,
        attack_type="Possible DoS/DDoS",
    )


def alert_attack(
    source_ip:   str,
    dst_port:    int,
    packet_rate: float,
    confidence:  float,
    attack_type: str = "DDoS",
):
    raise_alert(
        Severity.DANGER,
        f"⚠️  {attack_type} ATTACK DETECTED!",
        source_ip=source_ip,
        dst_port=dst_port,
        packet_rate=packet_rate,
        confidence=confidence,
        attack_type=attack_type,
    )


def alert_critical(
    source_ip:   str,
    dst_port:    int,
    packet_rate: float,
    confidence:  float,
    attack_type: str = "Volumetric DDoS",
):
    raise_alert(
        Severity.CRITICAL,
        f"🚨 CRITICAL: {attack_type} — IMMEDIATE ACTION REQUIRED!",
        source_ip=source_ip,
        dst_port=dst_port,
        packet_rate=packet_rate,
        confidence=confidence,
        attack_type=attack_type,
    )


# ─────────────────────────────────────────────────────────────
# 6.  Alert History Access
# ─────────────────────────────────────────────────────────────
def get_recent_alerts(n: int = 50) -> list:
    """Return the N most recent alerts as a list of dicts."""
    return list(_alert_history)[:n]


def get_stats() -> dict:
    """Return current alert statistics."""
    return dict(_stats)


def print_stats():
    print(f"\n{Fore.CYAN}{'═'*40}")
    print("  ALERT STATISTICS")
    print(f"{'═'*40}{Style.RESET_ALL}")
    for key, val in _stats.items():
        label = key.upper().ljust(10)
        bar   = "█" * min(val, 40)
        print(f"  {label}: {val:>5}  {Fore.CYAN}{bar}{Style.RESET_ALL}")
    print()


# ─────────────────────────────────────────────────────────────
# 7.  Quick Test
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print(Fore.CYAN + "\n=== Alert Engine Test ===" + Style.RESET_ALL)

    alert_normal("192.168.1.10", confidence=0.97)
    alert_suspicious("10.0.0.55", packet_rate=3500, confidence=0.72)
    alert_attack("203.0.113.45", dst_port=80, packet_rate=15000,
                  confidence=0.91, attack_type="SYN Flood")
    alert_critical("198.51.100.7", dst_port=443, packet_rate=85000,
                    confidence=0.99, attack_type="Volumetric DDoS")

    print_stats()
    print(f"Recent alerts: {len(get_recent_alerts())}")
