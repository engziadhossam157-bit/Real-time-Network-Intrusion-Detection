"""The detection engine: capture packets, build flows, classify, keep alerts."""
import collections
import queue
import json
import os
import threading
import time

import joblib
import pandas as pd

from .features import FEATURES, FlowTable, parse_packet


class Engine:
    def __init__(self, model_dir="model", threshold=0.6):
        self.model_dir = model_dir
        self.threshold = threshold
        self.model = None
        self.classes = []
        self.meta = {}
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.threads = []
        self.mode = None
        self.error = None
        self.reset_stats()
        self.load_model()

    # ---------- model ----------
    def load_model(self):
        path = os.path.join(self.model_dir, "model.joblib")
        if not os.path.exists(path):
            self.error = "No trained model yet. Run train.py first (see README)."
            return
        self.model = joblib.load(path)
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1  # small batches are faster on one thread
        with open(os.path.join(self.model_dir, "meta.json")) as f:
            self.meta = json.load(f)
        self.classes = self.meta["classes"]
        if self.meta.get("features") != FEATURES:
            self.error = "The model was trained with a different feature list. Train it again."
            self.model = None

    def classify(self, rows):
        """rows: list of feature dicts. Returns list of (label, confidence)."""
        X = pd.DataFrame([{k: r[k] for k in FEATURES} for r in rows], columns=FEATURES).astype("float32")
        proba = self.model.predict_proba(X)
        out = []
        for p in proba:
            i = int(p.argmax())
            label = self.classes[i]
            # Only call it an attack when the model is confident enough.
            if label != "Benign" and p[i] < self.threshold:
                label = "Benign"
            out.append((label, float(p[i])))
        return out

    # ---------- stats ----------
    def reset_stats(self):
        with self.lock:
            self.started_at = None
            self.packets = 0
            self.flows_done = 0
            self.attacks = 0
            self.by_type = collections.Counter()
            self.alerts = collections.deque(maxlen=200)
            self.timeline = collections.deque(maxlen=60)  # one entry per second
            self.current_sec = {"t": int(time.time()), "benign": 0, "attack": 0}
            self.latencies = collections.deque(maxlen=500)
            self.demo_correct = 0
            self.demo_total = 0

    def _tick(self, now):
        sec = int(now)
        if sec != self.current_sec["t"]:
            self.timeline.append(self.current_sec)
            # fill empty seconds so the chart keeps moving
            for s in range(self.current_sec["t"] + 1, sec):
                self.timeline.append({"t": s, "benign": 0, "attack": 0})
            self.current_sec = {"t": sec, "benign": 0, "attack": 0}

    def _record(self, flows, results, true_labels=None):
        now = time.time()
        with self.lock:
            self._tick(now)
            for i, (flow, (label, conf)) in enumerate(zip(flows, results)):
                self.flows_done += 1
                if true_labels is not None:
                    self.demo_total += 1
                    self.demo_correct += int(true_labels[i] == label)
                if label == "Benign":
                    self.current_sec["benign"] += 1
                    continue
                self.attacks += 1
                self.current_sec["attack"] += 1
                self.by_type[label] += 1
                s = flow.summary() if hasattr(flow, "summary") else flow.get("_summary", flow)
                latency_ms = max(0.0, (now - s["last"]) * 1000) if s.get("last") else None
                if latency_ms is not None:
                    self.latencies.append(latency_ms)
                alert = {
                    "time": time.strftime("%H:%M:%S", time.localtime(now)),
                    "type": label,
                    "confidence": round(conf * 100, 1),
                    "src": s.get("src", "-"),
                    "dst": s.get("dst", "-"),
                    "dport": s.get("dport", "-"),
                    "proto": s.get("proto", "-"),
                    "packets": s.get("packets", "-"),
                    "latency_ms": round(latency_ms, 1) if latency_ms is not None else None,
                }
                if true_labels is not None:
                    alert["true"] = true_labels[i]
                self.alerts.appendleft(alert)

    def state(self):
        with self.lock:
            self._tick(time.time())
            lat = list(self.latencies)
            return {
                "running": self.mode is not None,
                "mode": self.mode,
                "error": self.error,
                "model": {k: self.meta.get(k) for k in ("model", "test_macro_f1", "test_accuracy", "trained_at")},
                "uptime": round(time.time() - self.started_at) if self.started_at else 0,
                "packets": self.packets,
                "flows": self.flows_done,
                "attacks": self.attacks,
                "by_type": dict(self.by_type.most_common()),
                "latency_avg_ms": round(sum(lat) / len(lat), 1) if lat else None,
                "latency_max_ms": round(max(lat), 1) if lat else None,
                "timeline": list(self.timeline)[-60:],
                "alerts": list(self.alerts)[:50],
                "demo_accuracy": round(self.demo_correct / self.demo_total * 100, 2) if self.demo_total else None,
            }

    # ---------- start / stop ----------
    def start(self, mode, iface=None, pcap=None, speed=200):
        if self.model is None:
            raise RuntimeError(self.error or "Model not loaded")
        self.stop()
        self.reset_stats()
        self.error = None
        self.stop_event.clear()
        self.pending = queue.Queue()
        self.started_at = time.time()
        if mode == "live":
            target, args = self._run_live, (iface,)
        elif mode == "pcap":
            if not pcap or not os.path.exists(pcap):
                raise ValueError(f"File not found: {pcap}")
            target, args = self._run_pcap, (pcap,)
        elif mode == "demo":
            if not os.path.exists(os.path.join(self.model_dir, "demo_flows.csv")):
                raise ValueError("demo_flows.csv is missing. Run train.py first.")
            target, args = self._run_demo, (speed,)
        else:
            raise ValueError("mode must be live, pcap or demo")
        self.mode = mode
        self.source_done = threading.Event()
        workers = [
            threading.Thread(target=self._guard, args=(target, args), daemon=True),
            threading.Thread(target=self._classifier, daemon=True),
        ]
        for t in workers:
            t.start()
        self.threads = workers

    def _guard(self, target, args):
        try:
            target(*args)
        except Exception as e:  # show the problem on the dashboard
            self.error = f"{type(e).__name__}: {e}"
        finally:
            self.source_done.set()

    def stop(self):
        self.stop_event.set()
        for t in self.threads:
            t.join(timeout=3)
        self.threads = []
        self.mode = None

    # ---------- classifier worker ----------
    def _submit(self, flows):
        for f in flows:
            self.pending.put(f)

    def _classifier(self):
        """Classify finished flows in batches, so the model is not called per flow."""
        while True:
            batch = []
            try:
                batch.append(self.pending.get(timeout=0.2))
                while len(batch) < 2000:
                    batch.append(self.pending.get_nowait())
            except queue.Empty:
                pass
            if batch:
                if isinstance(batch[0], tuple):  # demo rows come with their true label
                    rows = [b[0] for b in batch]
                    self._record(rows, self.classify(rows), true_labels=[b[1] for b in batch])
                else:
                    self._record(batch, self.classify([f.features() for f in batch]))
            elif self.source_done.is_set() or self.stop_event.is_set():
                break
        if not self.stop_event.is_set():
            self.mode = None  # the source finished on its own (end of a pcap file)

    # ---------- packet sources ----------
    def _run_live(self, iface):
        from scapy.all import AsyncSniffer

        table = FlowTable()
        table_lock = threading.Lock()

        def on_packet(pkt):
            p = parse_packet(pkt)
            if p is None:
                return
            with self.lock:
                self.packets += 1
            with table_lock:
                done = table.add(p)
            self._submit(done)

        sniffer = AsyncSniffer(iface=iface or None, prn=on_packet, store=False, filter="ip")
        sniffer.start()
        try:
            while not self.stop_event.wait(1.0):
                if not sniffer.running:
                    raise RuntimeError("Capture stopped. On Windows, install Npcap and run as Administrator.")
                with table_lock:
                    done = table.expire()
                self._submit(done)
        finally:
            if sniffer.running:
                sniffer.stop()
            with table_lock:
                self._submit(table.expire(all_flows=True))

    def _run_pcap(self, path):
        """Replay a capture file at its recorded speed, as if it were live traffic."""
        from scapy.all import PcapReader  # scapy.all also loads the Ethernet decoder

        table = FlowTable()
        start_wall, start_pkt, last_check = time.time(), None, time.time()

        def check():
            nonlocal last_check
            if time.time() - last_check >= 1.0:
                last_check = time.time()
                self._submit(table.expire(now=last_check))

        with PcapReader(path) as reader:
            for pkt in reader:
                if self.stop_event.is_set():
                    return
                p = parse_packet(pkt)
                if p is None:
                    continue
                if start_pkt is None:
                    start_pkt = p["ts"]
                target = start_wall + (p["ts"] - start_pkt)
                while not self.stop_event.is_set() and time.time() < target:
                    self.stop_event.wait(min(target - time.time(), 0.5))
                    check()
                p["ts"] = target  # packet time on today's clock
                with self.lock:
                    self.packets += 1
                self._submit(table.add(p))
                check()
        # After the last packet, quiet flows still end after the idle timeout.
        while table.flows and not self.stop_event.wait(0.5):
            check()
        self._submit(table.expire(all_flows=True))

    def _run_demo(self, per_second):
        """Replay labelled test flows from CICIDS2017 so the app can be shown anywhere."""
        df = pd.read_csv(os.path.join(self.model_dir, "demo_flows.csv"))
        labels = df.pop("Label").tolist()
        rows = df[FEATURES].to_dict("records")
        i = 0
        per_tick = max(1, int(per_second) // 10)
        while not self.stop_event.wait(0.1):
            now = time.time()
            for _ in range(per_tick):
                r = dict(rows[i % len(rows)])
                r["_summary"] = {"src": "dataset", "dst": f"row {i % len(rows)}", "dport": "-", "proto": "-",
                                 "packets": int(r["Total Fwd Packets"] + r["Total Backward Packets"]), "last": now}
                self.pending.put((r, labels[i % len(rows)]))
                i += 1
