"""Web dashboard for the intrusion detection system.

Run (as Administrator on Windows, so it can capture packets):
    python app.py
Then open http://127.0.0.1:5000
"""
import os

from flask import Flask, jsonify, render_template, request

from nids import network, wifi
from nids.engine import Engine

app = Flask(__name__)
engine = Engine(model_dir=os.environ.get("NIDS_MODEL_DIR", "model"))


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/state")
def state():
    return jsonify(engine.state())


@app.get("/api/interfaces")
def interfaces():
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
    return jsonify(wifi.scan())


@app.post("/api/start")
def start():
    body = request.get_json(force=True, silent=True) or {}
    try:
        engine.start(
            mode=body.get("mode", "demo"),
            iface=body.get("iface") or None,
            pcap=body.get("pcap") or None,
            speed=int(body.get("speed", 200)),
        )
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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
