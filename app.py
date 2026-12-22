"""Web dashboard for the intrusion detection system.

Run (as Administrator on Windows, so it can capture packets):
    python app.py
Then open http://127.0.0.1:5000

Settings (environment variables):
    NIDS_PASSWORD  ask for this password before showing anything. Use it
                   whenever the dashboard can be reached from the internet
                   (share.bat sets it).
    NIDS_PUBLIC=1  online demo server: no live capture, no Wi-Fi list, replay
                   only the captures in the samples folder, and start in Demo
                   mode. A server would only see its own traffic, so live
                   capture there shows nothing useful.
"""
import hmac
import os

from flask import Flask, Response, jsonify, render_template, request

from nids import network, wifi
from nids.engine import Engine

PUBLIC = os.environ.get("NIDS_PUBLIC") == "1"
PASSWORD = os.environ.get("NIDS_PASSWORD") or ""
SAMPLES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")

app = Flask(__name__)
engine = Engine(model_dir=os.environ.get("NIDS_MODEL_DIR", "model"))


def sample_files():
    try:
        return sorted(f for f in os.listdir(SAMPLES) if f.lower().endswith((".pcap", ".pcapng")))
    except OSError:
        return []


@app.before_request
def check_password():
    if not PASSWORD:
        return None
    auth = request.authorization
    if auth and hmac.compare_digest((auth.password or "").encode(), PASSWORD.encode()):
        return None
    return Response("This dashboard needs a password.", 401,
                    {"WWW-Authenticate": 'Basic realm="Network Intrusion Detection"'})


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/config")
def config():
    return jsonify({"public": PUBLIC, "samples": sample_files()})


@app.get("/api/state")
def state():
    return jsonify(engine.state())


@app.get("/api/interfaces")
def interfaces():
    if PUBLIC:
        return jsonify([])
    try:
        items = []
        for i in network.all_interfaces():
            label = f"{i['name']}: {i['description']}"
            if i["network_name"]:
                label = f"{i['kind']} \"{i['network_name']}\" ({i['name']}, {i['ip']})"
            elif i["ip"]:
                label += f" ({i['ip']})"
            items.append({"name": i["name"], "label": label, "connected": i["connected"]})
        return jsonify(items)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.get("/api/wifi")
def wifi_networks():
    if PUBLIC:
        return jsonify({"available": False, "error": "Not available on the online demo.", "networks": [],
                        "warnings": [], "access_points": 0, "connected": None, "updated": ""})
    return jsonify(wifi.scan())


@app.post("/api/start")
def start():
    body = request.get_json(force=True, silent=True) or {}
    mode = body.get("mode", "demo")
    pcap = body.get("pcap") or None
    try:
        speed = int(body.get("speed", 200))
        if PUBLIC:
            if mode == "live":
                raise ValueError("Live capture is not available on the online demo. "
                                 "It would only see the server's own traffic.")
            speed = min(1000, max(10, speed))
            if mode == "pcap":
                # Only the captures that come with the app, never a path on the server.
                if pcap not in sample_files():
                    raise ValueError("Pick one of the sample captures.")
                pcap = os.path.join(SAMPLES, pcap)
        engine.start(mode=mode, iface=body.get("iface") or None, pcap=pcap, speed=speed)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.post("/api/stop")
def stop():
    engine.stop()
    return jsonify({"ok": True})


@app.post("/api/threshold")
def threshold():
    body = request.get_json(force=True, silent=True) or {}
    engine.threshold = min(0.99, max(0.3, float(body.get("value", 0.6))))
    return jsonify({"ok": True, "threshold": engine.threshold})


if PUBLIC and engine.model is not None:
    engine.start(mode="demo", speed=200)  # visitors see it working straight away


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False, threaded=True)
