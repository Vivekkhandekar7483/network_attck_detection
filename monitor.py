"""
============================================================
PHASE 5.4 - Real-Time Network Packet Monitor
============================================================
File: monitor.py
Description:
    - Captures live network packets using Scapy (or simulates)
    - Extracts flow-level features from packets
    - Feeds features to the trained ML model
    - Triggers alerts via alert.py
    - Streams results to the Flask dashboard
    - Handles graceful shutdown
============================================================
"""

import os
import sys
import time
import signal
import random
import threading
import numpy as np
import joblib
from datetime import datetime
from collections import defaultdict, deque
from colorama import Fore, Style, init as colorama_init

import alert as alert_engine
from alert import (
    alert_normal, alert_suspicious, alert_attack, alert_critical, Severity
)

colorama_init(autoreset=True)

MODELS_DIR = "models"

# ─────────────────────────────────────────────────────────────
# 1.  Load Model & Scaler
# ─────────────────────────────────────────────────────────────
def load_model_artifacts():
    model_path  = os.path.join(MODELS_DIR, "ddos_model.pkl")
    scaler_path = os.path.join(MODELS_DIR, "scaler.pkl")
    feat_path   = os.path.join(MODELS_DIR, "feature_list.pkl")

    if not all(os.path.exists(p) for p in [model_path, scaler_path, feat_path]):
        print(Fore.RED + "\n[ERROR] Model not found! Run 'python train.py' first.\n" + Style.RESET_ALL)
        sys.exit(1)

    model    = joblib.load(model_path)
    scaler   = joblib.load(scaler_path)
    features = joblib.load(feat_path)

    print(Fore.GREEN + f"[INFO] Model loaded  : {model.__class__.__name__}" + Style.RESET_ALL)
    print(Fore.GREEN + f"[INFO] Features used : {len(features)}" + Style.RESET_ALL)
    return model, scaler, features


# ─────────────────────────────────────────────────────────────
# 2.  Flow Tracker
#     Aggregates packet-level data into flow-level features
# ─────────────────────────────────────────────────────────────
class FlowTracker:
    """Tracks active network flows and computes features."""

    def __init__(self, window_secs: int = 5):
        self.window    = window_secs
        self._flows    = defaultdict(list)   # key → list of (timestamp, size)
        self._lock     = threading.Lock()

    def add_packet(self, flow_key: str, size: int, timestamp: float):
        with self._lock:
            self._flows[flow_key].append((timestamp, size))
            self._prune(flow_key, timestamp)

    def _prune(self, flow_key, now):
        cutoff = now - self.window
        self._flows[flow_key] = [
            (t, s) for t, s in self._flows[flow_key] if t >= cutoff
        ]

    def get_stats(self, flow_key: str) -> dict:
        with self._lock:
            packets = self._flows.get(flow_key, [])
            n = len(packets)
            if n == 0:
                return {"packet_count": 0, "byte_total": 0, "pkt_rate": 0}
            sizes    = [s for _, s in packets]
            ts_list  = [t for t, _ in packets]
            duration = max(ts_list) - min(ts_list) if len(ts_list) > 1 else 1e-6
            return {
                "packet_count": n,
                "byte_total":   sum(sizes),
                "pkt_rate":     n / max(duration, 1),
                "mean_size":    np.mean(sizes),
                "std_size":     np.std(sizes) if n > 1 else 0,
                "duration":     duration,
            }

    def active_flow_count(self) -> int:
        return len(self._flows)


flow_tracker = FlowTracker(window_secs=5)

# Shared state for dashboard
_monitor_state = {
    "running":        False,
    "packets_seen":   0,
    "attacks_found":  0,
    "normal_found":   0,
    "last_alert":     None,
    "traffic_history":deque(maxlen=60),   # last 60 data points for chart
    "recent_packets": deque(maxlen=100),  # last 100 for live table
}


def get_monitor_state() -> dict:
    return dict(_monitor_state)


# ─────────────────────────────────────────────────────────────
# 3.  Feature Vector Builder
#     Converts flow stats + packet info → ML feature array
# ─────────────────────────────────────────────────────────────
def build_feature_vector(pkt_info: dict, flow_stats: dict,
                          feature_names: list) -> np.ndarray:
    """
    Build a feature vector matching the training feature set.
    For live capture, many features are approximated.
    """
    src_ip   = pkt_info.get("src_ip",   "0.0.0.0")
    dst_port = pkt_info.get("dst_port", 80)
    proto    = pkt_info.get("proto",    6)
    size     = pkt_info.get("size",     64)

    pkt_count = flow_stats.get("packet_count", 1)
    byte_tot  = flow_stats.get("byte_total",   size)
    pkt_rate  = flow_stats.get("pkt_rate",     1)
    mean_sz   = flow_stats.get("mean_size",    size)
    std_sz    = flow_stats.get("std_size",     0)
    duration  = flow_stats.get("duration",     1)

    # Map feature names to computed values (approximate)
    base_map = {
        "Dst Port":          dst_port,
        "Protocol":          proto,
        "Flow Duration":     duration * 1e6,
        "Tot Fwd Pkts":      pkt_count,
        "Tot Bwd Pkts":      max(0, pkt_count // 10),
        "TotLen Fwd Pkts":   byte_tot,
        "TotLen Bwd Pkts":   byte_tot // 10,
        "Fwd Pkt Len Max":   size,
        "Fwd Pkt Len Min":   max(40, size // 2),
        "Fwd Pkt Len Mean":  mean_sz,
        "Bwd Pkt Len Max":   mean_sz // 2,
        "Bwd Pkt Len Min":   20,
        "Bwd Pkt Len Mean":  mean_sz // 3,
        "Flow Byts/s":       byte_tot / max(duration, 1),
        "Flow Pkts/s":       pkt_rate,
        "Flow IAT Mean":     (duration * 1e6) / max(pkt_count, 1),
        "Flow IAT Std":      std_sz * 100,
        "Flow IAT Max":      duration * 1e6,
        "Flow IAT Min":      10,
        "Fwd IAT Tot":       duration * 1e6,
        "Fwd IAT Mean":      (duration * 1e6) / max(pkt_count, 1),
        "Bwd IAT Tot":       (duration * 1e6) / 10,
        "Bwd IAT Mean":      (duration * 1e6) / max(pkt_count, 10),
        "Fwd PSH Flags":     0,
        "Bwd PSH Flags":     0,
        "Fwd URG Flags":     0,
        "Bwd URG Flags":     0,
        "Fwd Header Len":    20,
        "Bwd Header Len":    20,
        "Fwd Pkts/s":        pkt_rate,
        "Bwd Pkts/s":        pkt_rate / 10,
        "Pkt Len Min":       max(40, size // 2),
        "Pkt Len Max":       size,
        "Pkt Len Mean":      mean_sz,
        "Pkt Len Std":       std_sz,
        "Pkt Len Var":       std_sz ** 2,
        "FIN Flag Cnt":      0,
        "SYN Flag Cnt":      1 if pkt_rate > 1000 else 0,
        "RST Flag Cnt":      0,
        "PSH Flag Cnt":      0,
        "ACK Flag Cnt":      1,
        "URG Flag Cnt":      0,
        "CWE Flag Count":    0,
        "ECE Flag Cnt":      0,
        "Down/Up Ratio":     0.1 if pkt_rate > 500 else 1.0,
        "Pkt Size Avg":      mean_sz,
        "Fwd Seg Size Avg":  mean_sz,
        "Bwd Seg Size Avg":  mean_sz / 3,
        "Init Fwd Win Byts": 65535 if pkt_rate < 100 else 512,
        "Init Bwd Win Byts": 65535 if pkt_rate < 100 else 512,
        "Active Mean":       duration * 500,
        "Active Std":        duration * 50,
        "Active Max":        duration * 1000,
        "Active Min":        duration * 100,
        "Idle Mean":         duration * 500,
        "Idle Std":          duration * 50,
        "Idle Max":          duration * 1000,
        "Idle Min":          duration * 100,
    }

    return np.array([base_map.get(f, 0) for f in feature_names], dtype=float)


# ─────────────────────────────────────────────────────────────
# 4.  Classification & Alert Dispatch
# ─────────────────────────────────────────────────────────────
def classify_and_alert(pkt_info: dict, model, scaler, features: list):
    """Run ML inference on a packet and raise appropriate alerts."""

    src_ip   = pkt_info.get("src_ip",   "0.0.0.0")
    dst_port = pkt_info.get("dst_port", 80)

    flow_key   = f"{src_ip}:{dst_port}"
    flow_stats = flow_tracker.get_stats(flow_key)
    pkt_rate   = flow_stats.get("pkt_rate", 0)

    fv = build_feature_vector(pkt_info, flow_stats, features)
    fv_scaled = scaler.transform(fv.reshape(1, -1))

    # ML prediction
    pred = model.predict(fv_scaled)[0]
    if hasattr(model, "predict_proba"):
        conf = model.predict_proba(fv_scaled)[0][pred]
    else:
        conf = 0.85

    _monitor_state["packets_seen"] += 1
    entry = {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "src_ip":    src_ip,
        "dst_port":  dst_port,
        "pkt_rate":  round(pkt_rate, 1),
        "label":     "ATTACK" if pred == 1 else "NORMAL",
        "conf":      round(conf * 100, 1),
    }
    _monitor_state["recent_packets"].appendleft(entry)

    ts = time.time()
    _monitor_state["traffic_history"].append({
        "time":    datetime.now().strftime("%H:%M:%S"),
        "rate":    round(pkt_rate, 1),
        "is_attack": int(pred),
    })

    if pred == 1:
        _monitor_state["attacks_found"] += 1
        if pkt_rate > 50_000 or conf > 0.98:
            alert_critical(src_ip, dst_port, pkt_rate, conf)
            _monitor_state["last_alert"] = "CRITICAL"
        else:
            alert_attack(src_ip, dst_port, pkt_rate, conf)
            _monitor_state["last_alert"] = "ATTACK"
    else:
        _monitor_state["normal_found"] += 1


# ─────────────────────────────────────────────────────────────
# 5a.  REAL Packet Capture (Scapy) — requires admin/root
# ─────────────────────────────────────────────────────────────
def _real_capture(model, scaler, features, interface: str = None):
    """Capture real packets using Scapy."""
    try:
        from scapy.all import sniff, IP, TCP, UDP
    except ImportError:
        print(Fore.RED + "[ERROR] Scapy not installed. Run: pip install scapy" + Style.RESET_ALL)
        return

    def _process(pkt):
        if not _monitor_state["running"]:
            return
        if IP not in pkt:
            return

        src_ip   = pkt[IP].src
        dst_port = 0
        proto    = pkt[IP].proto
        size     = len(pkt)

        if TCP in pkt:
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            dst_port = pkt[UDP].dport

        pkt_info = {
            "src_ip":   src_ip,
            "dst_port": dst_port,
            "proto":    proto,
            "size":     size,
        }
        flow_key = f"{src_ip}:{dst_port}"
        flow_tracker.add_packet(flow_key, size, time.time())
        classify_and_alert(pkt_info, model, scaler, features)

    kwargs = {"prn": _process, "store": False}
    if interface:
        kwargs["iface"] = interface

    print(Fore.GREEN + f"[LIVE] Sniffing on interface: {interface or 'default'}" + Style.RESET_ALL)
    print("[INFO] Press Ctrl+C to stop...\n")
    sniff(**kwargs)


# ─────────────────────────────────────────────────────────────
# 5b.  SIMULATED Packet Stream (no root needed)
# ─────────────────────────────────────────────────────────────
def _simulated_capture(model, scaler, features,
                        attack_probability: float = 0.30,
                        pps: float = 5.0):
    """
    Simulate network traffic for demo/testing without admin rights.
    attack_probability: fraction of packets that simulate attacks (0-1)
    pps: packets per simulated second
    """
    attack_ips   = ["198.51.100.10", "203.0.113.77", "192.0.2.5",
                     "10.10.10.10",  "172.16.0.99"]
    normal_ips   = ["192.168.1.1",   "192.168.1.15", "192.168.1.42",
                     "192.168.0.5",  "10.0.0.100"]
    protocols    = [6, 17]

    print(Fore.CYAN + "\n[SIM] Starting simulated traffic monitor..." + Style.RESET_ALL)
    print(f"[SIM] Packets/sec : {pps}  |  Attack probability: {attack_probability*100:.0f}%")
    print("[INFO] Press Ctrl+C to stop...\n")

    interval = 1.0 / pps

    while _monitor_state["running"]:
        is_attack = random.random() < attack_probability

        if is_attack:
            src_ip   = random.choice(attack_ips)
            dst_port = random.choice([80, 443])
            size     = random.randint(40, 80)
            proto    = 6
            # High-rate: push many packets quickly
            rate_mult = random.randint(5, 20)
            for _ in range(rate_mult):
                flow_tracker.add_packet(f"{src_ip}:{dst_port}", size, time.time())
        else:
            src_ip   = random.choice(normal_ips)
            dst_port = random.choice([80, 443, 8080, 22, 3306])
            size     = random.randint(200, 1400)
            proto    = random.choice(protocols)
            flow_tracker.add_packet(f"{src_ip}:{dst_port}", size, time.time())

        pkt_info = {
            "src_ip":   src_ip,
            "dst_port": dst_port,
            "proto":    proto,
            "size":     size,
        }
        classify_and_alert(pkt_info, model, scaler, features)
        time.sleep(interval)


# ─────────────────────────────────────────────────────────────
# 6.  Public Start / Stop API
# ─────────────────────────────────────────────────────────────
_monitor_thread = None


def start_monitor(
    mode:               str   = "simulate",
    interface:          str   = None,
    attack_probability: float = 0.30,
    pps:                float = 5.0,
):
    """
    Start network monitoring in a background thread.

    Parameters
    ----------
    mode   : "simulate" (no admin) or "live" (needs admin/root + Scapy)
    interface : NIC name for live capture (e.g. "eth0", "Wi-Fi")
    attack_probability : for simulation mode, fraction of attack packets
    pps    : packets per second for simulation
    """
    global _monitor_thread

    if _monitor_state["running"]:
        print("[WARN] Monitor is already running!")
        return

    model, scaler, features = load_model_artifacts()
    _monitor_state["running"] = True

    if mode == "live":
        target = _real_capture
        kwargs = {"model": model, "scaler": scaler, "features": features,
                  "interface": interface}
    else:
        target = _simulated_capture
        kwargs = {"model": model, "scaler": scaler, "features": features,
                  "attack_probability": attack_probability, "pps": pps}

    _monitor_thread = threading.Thread(target=target, kwargs=kwargs, daemon=True)
    _monitor_thread.start()
    print(Fore.GREEN + f"[INFO] Monitor started in '{mode}' mode." + Style.RESET_ALL)


def stop_monitor():
    """Signal the monitor to stop gracefully."""
    _monitor_state["running"] = False
    print(Fore.YELLOW + "\n[INFO] Monitor stopping..." + Style.RESET_ALL)


# ─────────────────────────────────────────────────────────────
# 7.  CLI Entry Point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="ML-Based DDoS Network Monitor"
    )
    parser.add_argument(
        "--mode", choices=["simulate", "live"], default="simulate",
        help="'simulate' for demo mode (no admin required), 'live' for real capture"
    )
    parser.add_argument(
        "--interface", default=None,
        help="Network interface for live capture (e.g. 'Wi-Fi', 'eth0')"
    )
    parser.add_argument(
        "--attack-prob", type=float, default=0.30,
        help="Attack probability in simulation mode (0.0–1.0)"
    )
    parser.add_argument(
        "--pps", type=float, default=3.0,
        help="Simulated packets per second"
    )
    args = parser.parse_args()

    print(Fore.CYAN + "\n" + "═"*60)
    print("  ML-Based DDoS Detection — Network Monitor")
    print("═"*60 + Style.RESET_ALL)

    def _handle_sigint(sig, frame):
        stop_monitor()
        alert_engine.print_stats()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_sigint)

    start_monitor(
        mode=args.mode,
        interface=args.interface,
        attack_probability=args.attack_prob,
        pps=args.pps,
    )

    # Keep main thread alive
    while _monitor_state["running"]:
        time.sleep(1)
