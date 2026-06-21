"""
============================================================
PHASE 5.5 - Flask Real-Time Dashboard (Backend)
============================================================
File: app.py
Description:
    - Serves the web dashboard at http://localhost:5000
    - REST API endpoints for stats, alerts, traffic data
    - Server-Sent Events (SSE) for real-time streaming
    - Starts/stops the network monitor via API
============================================================
"""

import os
import json
import time
import queue
import threading
from datetime import datetime
from flask import Flask, render_template, jsonify, request, Response, send_from_directory
from flask_cors import CORS

import alert as alert_engine
import monitor as monitor_engine

# ─────────────────────────────────────────────────────────────
# App Setup
# ─────────────────────────────────────────────────────────────
app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

# ─────────────────────────────────────────────────────────────
# SSE Subscribers
# ─────────────────────────────────────────────────────────────
_sse_subscribers = []
_sse_lock = threading.Lock()


def _broadcast(data: dict):
    """Push data to all SSE subscribers."""
    msg = f"data: {json.dumps(data)}\n\n"
    with _sse_lock:
        dead = []
        for q in _sse_subscribers:
            try:
                q.put_nowait(msg)
            except Exception:
                dead.append(q)
        for q in dead:
            _sse_subscribers.remove(q)


# ─────────────────────────────────────────────────────────────
# Background broadcaster thread
# ─────────────────────────────────────────────────────────────
def _broadcaster():
    while True:
        state = monitor_engine.get_monitor_state()
        data  = {
            "type":          "stats",
            "running":       state["running"],
            "packets_seen":  state["packets_seen"],
            "attacks_found": state["attacks_found"],
            "normal_found":  state["normal_found"],
            "last_alert":    state["last_alert"],
            "alert_stats":   alert_engine.get_stats(),
            "recent_packets": list(state["recent_packets"])[:20],
            "traffic_history": list(state["traffic_history"])[-30:],
            "timestamp":     datetime.now().isoformat(),
        }
        _broadcast(data)
        time.sleep(1.5)

_broadcast_thread = threading.Thread(target=_broadcaster, daemon=True)
_broadcast_thread.start()


# ─────────────────────────────────────────────────────────────
# Routes — Dashboard
# ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


# ─────────────────────────────────────────────────────────────
# Routes — SSE Stream
# ─────────────────────────────────────────────────────────────
@app.route("/stream")
def stream():
    q = queue.Queue(maxsize=50)
    with _sse_lock:
        _sse_subscribers.append(q)

    def generate():
        try:
            yield "data: {\"type\": \"connected\"}\n\n"
            while True:
                try:
                    msg = q.get(timeout=30)
                    yield msg
                except queue.Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            with _sse_lock:
                if q in _sse_subscribers:
                    _sse_subscribers.remove(q)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


# ─────────────────────────────────────────────────────────────
# Routes — Monitor Control
# ─────────────────────────────────────────────────────────────
@app.route("/api/monitor/start", methods=["POST"])
def start_monitor():
    data  = request.get_json(silent=True) or {}
    mode  = data.get("mode",         "simulate")
    iface = data.get("interface",    None)
    prob  = float(data.get("attack_prob", 0.35))
    pps   = float(data.get("pps",         4.0))

    state = monitor_engine.get_monitor_state()
    if state["running"]:
        return jsonify({"status": "already_running"})

    monitor_engine.start_monitor(
        mode=mode, interface=iface,
        attack_probability=prob, pps=pps
    )
    return jsonify({"status": "started", "mode": mode})


@app.route("/api/monitor/stop", methods=["POST"])
def stop_monitor():
    monitor_engine.stop_monitor()
    return jsonify({"status": "stopped"})


# ─────────────────────────────────────────────────────────────
# Routes — Data API
# ─────────────────────────────────────────────────────────────
@app.route("/api/stats")
def api_stats():
    state = monitor_engine.get_monitor_state()
    return jsonify({
        "running":        state["running"],
        "packets_seen":   state["packets_seen"],
        "attacks_found":  state["attacks_found"],
        "normal_found":   state["normal_found"],
        "alert_stats":    alert_engine.get_stats(),
    })


@app.route("/api/alerts")
def api_alerts():
    n = int(request.args.get("n", 50))
    return jsonify(alert_engine.get_recent_alerts(n))


@app.route("/api/traffic")
def api_traffic():
    state = monitor_engine.get_monitor_state()
    return jsonify(list(state["traffic_history"]))


@app.route("/api/packets")
def api_packets():
    state = monitor_engine.get_monitor_state()
    return jsonify(list(state["recent_packets"])[:50])


@app.route("/api/model-info")
def api_model_info():
    import joblib
    try:
        meta = joblib.load(os.path.join("models", "model_meta.pkl"))
        feats = joblib.load(os.path.join("models", "feature_list.pkl"))
        return jsonify({
            "model_name":   meta["name"],
            "accuracy":     meta["accuracy"],
            "f1_score":     meta["f1"],
            "features":     len(feats),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/reports/<path:filename>")
def serve_report(filename):
    return send_from_directory("reports", filename)


# ─────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)

    print(Fore.CYAN + "\n" + "═"*60)
    print("  ML-Based DDoS Detection — Web Dashboard")
    print("═"*60)
    print(f"  Dashboard: http://127.0.0.1:5000")
    print(f"  API Docs : http://127.0.0.1:5000/api/stats")
    print("═"*60 + Style.RESET_ALL + "\n")

    # Auto-start in simulation mode on launch
    auto_start = "--no-auto" not in sys.argv
    if auto_start:
        monitor_engine.start_monitor(mode="simulate", attack_probability=0.35, pps=4.0)

    app.run(debug=False, host="0.0.0.0", port=5000, threaded=True)
