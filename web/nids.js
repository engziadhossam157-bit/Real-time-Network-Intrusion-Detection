/* Network intrusion detection in the browser.

   A port of nids/features.py and nids/engine.py: it reads pcap and pcapng
   captures, groups packets into flows, computes the same CICIDS2017 features,
   applies the same flood rule, and runs the same trained Random Forest
   (exported by build_web.py). Works in the browser and in Node (for tests).
*/
(function (root) {
  "use strict";

  const FIN = 0x01, SYN = 0x02, RST = 0x04, ACK = 0x10;

  const FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Bwd IAT Total", "Bwd IAT Mean",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Average Packet Size",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
  ];

  // ---------------------------------------------------------------- model
  /* The Random Forest. meta comes from forest.json, buffer is the
     decompressed forest.bin. Thresholds are float32 rounded down, so with
     float32 features every split goes the same way as in scikit-learn. */
  class Forest {
    constructor(meta, buffer) {
      if (JSON.stringify(meta.features) !== JSON.stringify(FEATURES)) {
        throw new Error("The model was exported with a different feature list.");
      }
      const n = meta.n_nodes, L = meta.n_leaves * meta.n_classes;
      let off = 0;
      this.threshold = new Float32Array(buffer, off, n); off += 4 * n;
      this.right = new Int32Array(buffer, off, n); off += 4 * n;
      this.leaf = new Float32Array(buffer, off, L); off += 4 * L;
      this.feature = new Uint8Array(buffer, off, n);
      this.meta = meta;
      this.classes = meta.classes;
      this.k = meta.n_classes;
      this.starts = meta.tree_start;
    }

    /* x: Float32Array of the features. Returns the class probabilities,
       the average over all trees, like predict_proba. */
    predictProba(x) {
      const k = this.k, out = new Float64Array(k);
      const feature = this.feature, threshold = this.threshold, right = this.right, leaf = this.leaf;
      for (let t = 0; t < this.starts.length; t++) {
        let i = this.starts[t];
        while (feature[i] !== 255) i = x[feature[i]] <= threshold[i] ? i + 1 : right[i];
        const b = right[i] * k;
        for (let c = 0; c < k; c++) out[c] += leaf[b + c];
      }
      for (let c = 0; c < k; c++) out[c] /= this.starts.length;
      return out;
    }
  }

  // ---------------------------------------------------------------- capture files
  /* Read a .pcap or .pcapng file. Returns [{ts, linktype, bytes}]. */
  function readCapture(buffer) {
    const dv = new DataView(buffer);
    if (buffer.byteLength < 24) throw new Error("The file is too small to be a capture.");
    const magic = dv.getUint32(0, true);
    if (magic === 0x0A0D0D0A) return readPcapNg(buffer, dv);
    let little, nano;
    if (magic === 0xa1b2c3d4) { little = true; nano = false; }
    else if (magic === 0xd4c3b2a1) { little = false; nano = false; }
    else if (magic === 0xa1b23c4d) { little = true; nano = true; }
    else if (magic === 0x4d3cb2a1) { little = false; nano = true; }
    else throw new Error("This is not a .pcap or .pcapng file.");
    const linktype = dv.getUint32(20, little) & 0x0fffffff;
    const out = [];
    let off = 24;
    while (off + 16 <= buffer.byteLength) {
      const sec = dv.getUint32(off, little), frac = dv.getUint32(off + 4, little);
      const len = dv.getUint32(off + 8, little);
      if (off + 16 + len > buffer.byteLength) break;  // cut-off last packet
      // One rounding, like scapy's exact decimal time turned into a float.
      const ts = nano ? sec + frac / 1e9 : (sec * 1e6 + frac) / 1e6;
      out.push({ ts, linktype, bytes: new Uint8Array(buffer, off + 16, len) });
      off += 16 + len;
    }
    return out;
  }

  function readPcapNg(buffer, dv) {
    const out = [];
    let off = 0, little = true, ifaces = [];
    while (off + 12 <= buffer.byteLength) {
      const type = dv.getUint32(off, little);
      if (type === 0x0A0D0D0A) {  // section header: sets the byte order
        little = dv.getUint32(off + 8, true) === 0x1A2B3C4D;
        ifaces = [];
      }
      const total = dv.getUint32(off + 4, little);
      if (total < 12 || off + total > buffer.byteLength) break;
      if (type === 1) {  // interface description
        const linktype = dv.getUint16(off + 8, little);
        let divisor = 1e6;
        let o = off + 16;
        while (o + 4 <= off + total - 4) {
          const code = dv.getUint16(o, little), len = dv.getUint16(o + 2, little);
          if (code === 0) break;
          if (code === 9 && len >= 1) {
            const v = dv.getUint8(o + 4);
            divisor = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v;
          }
          o += 4 + Math.ceil(len / 4) * 4;
        }
        ifaces.push({ linktype, divisor });
      } else if (type === 6 || type === 2) {  // enhanced (or old) packet block
        const id = type === 6 ? dv.getUint32(off + 8, little) : dv.getUint16(off + 8, little);
        const iface = ifaces[id];
        if (iface) {
          const units = dv.getUint32(off + 12, little) * 4294967296 + dv.getUint32(off + 16, little);
          const len = dv.getUint32(off + 20, little);
          if (off + 28 + len <= buffer.byteLength) {
            out.push({ ts: units / iface.divisor, linktype: iface.linktype,
                       bytes: new Uint8Array(buffer, off + 28, len) });
          }
        }
      }
      off += total;
    }
    return out;
  }

  // ---------------------------------------------------------------- packets
  const u16 = (b, o) => (b[o] << 8) | b[o + 1];

  /* Read the fields we need from one packet, like parse_packet in
     features.py. Returns null for anything that is not IPv4. */
  function parsePacket(b, linktype, ts) {
    let off;
    if (linktype === 1) {  // Ethernet, with VLAN tags
      if (b.length < 14) return null;
      let type = u16(b, 12);
      off = 14;
      while ((type === 0x8100 || type === 0x88a8) && b.length >= off + 4) {
        type = u16(b, off + 2);
        off += 4;
      }
      if (type !== 0x0800) return null;
    } else if (linktype === 101 || linktype === 12 || linktype === 14 || linktype === 228) {
      off = 0;  // raw IP
    } else if (linktype === 113) {  // Linux cooked capture
      if (b.length < 16 || u16(b, 14) !== 0x0800) return null;
      off = 16;
    } else if (linktype === 276) {  // Linux cooked capture v2
      if (b.length < 20 || u16(b, 0) !== 0x0800) return null;
      off = 20;
    } else if (linktype === 0 || linktype === 108) {  // BSD loopback
      if (b.length < 4) return null;
      const fam = b[0] | b[1] | b[2] | b[3];
      if (fam !== 2) return null;
      off = 4;
    } else {
      return null;
    }
    if (b.length < off + 20 || b[off] >> 4 !== 4) return null;

    const ipHdr = ((b[off] & 0x0f) || 5) * 4;
    let ipTotal = u16(b, off + 2);
    if (!ipTotal) ipTotal = b.length - off;
    const proto = b[off + 9];
    const p = {
      ts,
      src: `${b[off + 12]}.${b[off + 13]}.${b[off + 14]}.${b[off + 15]}`,
      dst: `${b[off + 16]}.${b[off + 17]}.${b[off + 18]}.${b[off + 19]}`,
      proto, sport: 0, dport: 0, flags: 0, win: -1, payload: 0,
    };
    const firstFragment = (u16(b, off + 6) & 0x1fff) === 0;
    const l4 = off + ipHdr;
    let l4Hdr = 0;
    if (proto === 6 && firstFragment && b.length >= l4 + 16) {
      p.sport = u16(b, l4);
      p.dport = u16(b, l4 + 2);
      p.flags = ((b[l4 + 12] & 1) << 8) | b[l4 + 13];
      p.win = u16(b, l4 + 14);
      l4Hdr = ((b[l4 + 12] >> 4) || 5) * 4;
    } else if (proto === 17 && firstFragment && b.length >= l4 + 4) {
      p.sport = u16(b, l4);
      p.dport = u16(b, l4 + 2);
      l4Hdr = 8;
    }
    let payload = Math.max(0, ipTotal - ipHdr - l4Hdr);
    // CICIDS2017 counted Ethernet padding as data: frames are padded to 60 bytes.
    const frame = 14 + ipTotal;
    if (frame < 60) payload += 60 - frame;
    p.payload = payload;
    return p;
  }

  // ---------------------------------------------------------------- flows
  const mean = v => { let s = 0; for (const x of v) s += x; return v.length ? s / v.length : 0; };
  const std = v => {
    if (v.length < 2) return 0;
    const m = mean(v);
    let s = 0;
    for (const x of v) s += (x - m) * (x - m);
    return Math.sqrt(s / (v.length - 1));
  };
  const iats = t => { const out = []; for (let i = 1; i < t.length; i++) out.push((t[i] - t[i - 1]) * 1e6); return out; };
  const sum = v => { let s = 0; for (const x of v) s += x; return s; };
  // Loops, not Math.max(...v): a long flood can have more packets than the stack allows.
  const max = v => { if (!v.length) return 0; let m = v[0]; for (const x of v) if (x > m) m = x; return m; };
  const min = v => { if (!v.length) return 0; let m = v[0]; for (const x of v) if (x < m) m = x; return m; };

  class Flow {
    constructor(p) {
      this.src = p.src; this.dst = p.dst;
      this.sport = p.sport; this.dport = p.dport; this.proto = p.proto;
      this.first = this.last = p.ts;
      this.fwdLen = []; this.bwdLen = [];
      this.allTimes = []; this.fwdTimes = []; this.bwdTimes = [];
      this.initWinFwd = -1; this.initWinBwd = -1;
      this.finSeen = 0; this.closed = false;
      this.add(p);
    }

    add(p) {
      this.last = p.ts;
      this.allTimes.push(p.ts);
      if (p.src === this.src && p.sport === this.sport) {
        this.fwdLen.push(p.payload); this.fwdTimes.push(p.ts);
        if (this.initWinFwd === -1 && p.proto === 6) this.initWinFwd = p.win;
      } else {
        this.bwdLen.push(p.payload); this.bwdTimes.push(p.ts);
        if (this.initWinBwd === -1 && p.proto === 6) this.initWinBwd = p.win;
      }
      // A TCP flow ends on a reset or once both sides sent FIN.
      if (p.flags & RST) this.closed = true;
      if (p.flags & FIN) { this.finSeen += 1; if (this.finSeen >= 2) this.closed = true; }
    }

    /* The features, in the order of FEATURES. */
    features() {
      const lengths = this.fwdLen.concat(this.bwdLen);
      const durationUs = (this.last - this.first) * 1e6;
      const seconds = durationUs / 1e6;
      const flowIat = iats(this.allTimes), fwdIat = iats(this.fwdTimes), bwdIat = iats(this.bwdTimes);
      const totalBytes = sum(lengths), n = lengths.length;
      return [
        durationUs, this.fwdLen.length, this.bwdLen.length, sum(this.fwdLen), sum(this.bwdLen),
        max(this.fwdLen), min(this.fwdLen), mean(this.fwdLen), std(this.fwdLen),
        max(this.bwdLen), min(this.bwdLen), mean(this.bwdLen), std(this.bwdLen),
        seconds > 0 ? totalBytes / seconds : 0, seconds > 0 ? n / seconds : 0,
        mean(flowIat), std(flowIat), max(flowIat), min(flowIat),
        sum(fwdIat), mean(fwdIat), sum(bwdIat), mean(bwdIat),
        min(lengths), max(lengths), mean(lengths), n ? totalBytes / n : 0,
        this.initWinFwd, this.initWinBwd,
      ];
    }

    summary() {
      return {
        src: this.src, dst: this.dst, sport: this.sport, dport: this.dport,
        proto: { 6: "TCP", 17: "UDP", 1: "ICMP" }[this.proto] || String(this.proto),
        packets: this.allTimes.length, first: this.first, last: this.last,
      };
    }
  }

  class FlowTable {
    constructor(idleTimeout = 3.0, activeTimeout = 60.0) {
      this.idleTimeout = idleTimeout;
      this.activeTimeout = activeTimeout;
      this.flows = new Map();
    }

    static key(p) {
      const a = `${p.src}|${p.sport}`, b = `${p.dst}|${p.dport}`;
      return (a < b ? a + "|" + b : b + "|" + a) + "|" + p.proto;
    }

    get size() { return this.flows.size; }

    add(p) {
      const done = [];
      const k = FlowTable.key(p);
      let flow = this.flows.get(k);
      if (flow && p.ts - flow.first > this.activeTimeout) {
        done.push(flow);
        this.flows.delete(k);
        flow = undefined;
      }
      if (!flow) { flow = new Flow(p); this.flows.set(k, flow); }
      else flow.add(p);
      if (flow.closed) { done.push(flow); this.flows.delete(k); }
      return done;
    }

    expire(now, all = false) {
      const done = [];
      for (const [k, f] of this.flows) {
        if (all || now - f.last > this.idleTimeout) { done.push(f); this.flows.delete(k); }
      }
      return done;
    }
  }

  /* The fixed flood rule from engine.py: more than `limit` new TCP
     connections per second from one machine to another, on fewer than
     `scanPorts` ports. */
  class FloodRule {
    constructor(second, limit = 150, scanPorts = 30) {
      this.second = second; this.limit = limit; this.scanPorts = scanPorts;
      this.counts = new Map();
    }

    see(p) {
      if (p.proto === 6 && (p.flags & SYN) && !(p.flags & ACK)) {
        const key = p.src + "|" + p.dst;
        let c = this.counts.get(key);
        if (!c) { c = { src: p.src, dst: p.dst, n: 0, ports: new Map() }; this.counts.set(key, c); }
        c.n += 1;
        c.ports.set(p.dport, (c.ports.get(p.dport) || 0) + 1);
      }
    }

    check(now) {
      if (Math.floor(now) === this.second) return [];
      const found = [];
      for (const c of this.counts.values()) {
        if (c.n > this.limit && c.ports.size < this.scanPorts) {
          let top = null, topN = -1;
          for (const [port, n] of c.ports) if (n > topN) { top = port; topN = n; }
          found.push({ src: c.src, dst: c.dst, count: c.n, dport: top, end: this.second + 1 });
        }
      }
      this.second = Math.floor(now);
      this.counts.clear();
      return found;
    }
  }

  /* Plays capture records through the flow table and the flood rule, on the
     capture's own clock. advance(T) handles every packet up to time T. */
  class Replayer {
    constructor(records) {
      this.records = records;
      this.i = 0;
      this.table = new FlowTable();
      this.rule = null;
      this.lastExpire = null;
      this.packets = 0;
      this.start = records.length ? records[0].ts : 0;
    }

    advance(T) {
      const flows = [], floods = [];
      while (this.i < this.records.length && this.records[this.i].ts <= T) {
        const r = this.records[this.i++];
        const p = parsePacket(r.bytes, r.linktype, r.ts);
        if (!p) continue;
        if (this.rule === null) { this.rule = new FloodRule(Math.floor(p.ts)); this.lastExpire = p.ts; }
        this.packets += 1;
        if (p.ts - this.lastExpire >= 1) { flows.push(...this.table.expire(p.ts)); this.lastExpire = p.ts; }
        floods.push(...this.rule.check(p.ts));
        this.rule.see(p);
        flows.push(...this.table.add(p));
      }
      if (this.rule !== null) {
        if (T - this.lastExpire >= 1) { flows.push(...this.table.expire(T)); this.lastExpire = T; }
        floods.push(...this.rule.check(T));
      }
      return { flows, floods };
    }

    get done() { return this.i >= this.records.length && this.table.size === 0; }
  }

  // ---------------------------------------------------------------- engine
  /* The dashboard's engine, with the same state() as engine.py. */
  class Engine {
    constructor() {
      this.forest = null; this.demo = null; this.threshold = 0.6;
      this.mode = null; this.error = null; this.notice = null; this.timer = null;
      this.resetStats();
    }

    setModel(forest, demo) {
      this.forest = forest;
      const n = demo.Label.length;
      this.demo = { n, labels: demo.Label, rows: [] };
      for (let i = 0; i < n; i++) {
        const x = new Float32Array(FEATURES.length);
        FEATURES.forEach((f, j) => { x[j] = demo[f][i]; });
        this.demo.rows.push(x);
      }
    }

    resetStats() {
      this.startedAt = null; this.packets = 0; this.flows = 0; this.attacks = 0;
      this.byType = new Map(); this.alerts = []; this.timeline = [];
      this.currentSec = { t: Math.floor(Date.now() / 1000), benign: 0, attack: 0 };
      this.latencies = []; this.demoCorrect = 0; this.demoTotal = 0; this.ruleAlerts = 0;
    }

    classify(x) {
      const p = this.forest.predictProba(x);
      let i = 0;
      for (let c = 1; c < p.length; c++) if (p[c] > p[i]) i = c;
      let label = this.forest.classes[i];
      // Only call it an attack when the model is confident enough.
      if (label !== "Benign" && p[i] < this.threshold) label = "Benign";
      return [label, p[i]];
    }

    tick(now) {
      const sec = Math.floor(now / 1000);
      if (sec !== this.currentSec.t) {
        this.timeline.push(this.currentSec);
        for (let s = this.currentSec.t + 1; s < sec; s++) this.timeline.push({ t: s, benign: 0, attack: 0 });
        if (this.timeline.length > 60) this.timeline.splice(0, this.timeline.length - 60);
        this.currentSec = { t: sec, benign: 0, attack: 0 };
      }
    }

    count(label) { this.byType.set(label, (this.byType.get(label) || 0) + 1); }

    addAlert(a) {
      this.alerts.unshift(a);
      if (this.alerts.length > 200) this.alerts.length = 200;
    }

    addLatency(ms) {
      this.latencies.push(ms);
      if (this.latencies.length > 500) this.latencies.shift();
    }

    record(label, conf, s, latencyMs, trueLabel) {
      const now = Date.now();
      this.tick(now);
      this.flows += 1;
      if (trueLabel !== undefined) { this.demoTotal += 1; if (trueLabel === label) this.demoCorrect += 1; }
      if (label === "Benign") { this.currentSec.benign += 1; return; }
      this.attacks += 1;
      this.currentSec.attack += 1;
      this.count(label);
      this.addLatency(latencyMs);
      const a = {
        time: new Date(now).toTimeString().slice(0, 8), type: label,
        confidence: Math.round(conf * 1000) / 10, src: s.src, dst: s.dst, dport: s.dport,
        proto: s.proto, packets: s.packets, latency_ms: Math.round(latencyMs * 10) / 10,
      };
      if (trueLabel !== undefined) a.true = trueLabel;
      this.addAlert(a);
    }

    recordFlood(f, latencyMs) {
      const now = Date.now();
      this.tick(now);
      this.attacks += 1; this.ruleAlerts += 1; this.currentSec.attack += 1;
      this.count("Flood (rule)");
      this.addLatency(latencyMs);
      this.addAlert({
        time: new Date(now).toTimeString().slice(0, 8), type: "Flood (rule)", confidence: null,
        src: f.src, dst: f.dst, dport: f.dport, proto: "TCP", packets: `${f.count} SYN/s`,
        latency_ms: Math.round(latencyMs * 10) / 10,
      });
    }

    state() {
      this.tick(Date.now());
      const lat = this.latencies;
      const byType = [...this.byType.entries()].sort((a, b) => b[1] - a[1]);
      const info = this.forest ? this.forest.meta.model_info : {};
      return {
        running: this.mode !== null, mode: this.mode, error: this.error, notice: this.notice,
        watching: [], auto: false, model: info,
        uptime: this.startedAt ? Math.round((Date.now() - this.startedAt) / 1000) : 0,
        packets: this.packets, flows: this.flows, attacks: this.attacks, rule_alerts: this.ruleAlerts,
        by_type: Object.fromEntries(byType),
        latency_avg_ms: lat.length ? Math.round(sum(lat) / lat.length * 10) / 10 : null,
        latency_max_ms: lat.length ? Math.round(Math.max(...lat) * 10) / 10 : null,
        timeline: this.timeline.slice(-60), alerts: this.alerts.slice(0, 50),
        demo_accuracy: this.demoTotal ? Math.round(this.demoCorrect / this.demoTotal * 10000) / 100 : null,
      };
    }

    stop() {
      if (this.timer) clearInterval(this.timer);
      this.timer = null;
      this.mode = null;
    }

    begin(mode) {
      if (!this.forest) throw new Error("The model is still loading. Try again in a moment.");
      this.stop();
      this.resetStats();
      this.error = null;
      this.mode = mode;
      this.startedAt = Date.now();
    }

    /* Classify labelled CICIDS2017 test flows, perSecond of them each second. */
    startDemo(perSecond = 200) {
      this.begin("demo");
      const perTick = Math.max(1, Math.floor(perSecond / 10));
      let i = 0;
      this.timer = setInterval(() => {
        for (let k = 0; k < perTick; k++) {
          const idx = i % this.demo.n;
          const x = this.demo.rows[idx];
          const t0 = performance.now();
          const [label, conf] = this.classify(x);
          const s = { src: "dataset", dst: `row ${idx}`, dport: "-", proto: "-",
                      packets: x[1] + x[2] };
          this.record(label, conf, s, performance.now() - t0, this.demo.labels[idx]);
          i += 1;
        }
      }, 100);
    }

    /* Replay capture records at their recorded speed, as if they were live. */
    startReplay(records) {
      if (!records.length) throw new Error("The capture has no packets.");
      this.begin("pcap");
      const rp = new Replayer(records);
      const wall0 = performance.now();
      const step = () => {
        const T = rp.start + (performance.now() - wall0) / 1000;  // the capture's clock
        const t0 = performance.now();
        const out = rp.advance(T);
        this.packets = rp.packets;
        for (const f of out.flows) {
          const [label, conf] = this.classify(Float32Array.from(f.features()));
          const s = f.summary();
          const latency = (T - s.last) * 1000 + (performance.now() - t0);
          this.record(label, conf, s, Math.max(0, latency));
        }
        for (const f of out.floods) this.recordFlood(f, Math.max(0, (T - f.end) * 1000));
        if (rp.done) this.stop();
      };
      this.timer = setInterval(step, 100);
      step();
    }
  }

  const NIDS = { FEATURES, Forest, readCapture, parsePacket, Flow, FlowTable, FloodRule, Replayer, Engine };
  if (typeof module !== "undefined" && module.exports) module.exports = NIDS;
  else root.NIDS = NIDS;
})(typeof self !== "undefined" ? self : this);
