"""Turn packets into flows and flows into the same features CICIDS2017 uses.

A flow is all packets between two endpoints (same IPs, ports and protocol),
in both directions. The first packet decides which side is "forward".
Times are in microseconds and packet lengths are payload bytes, like
CICFlowMeter, the tool that made the CICIDS2017 dataset.
"""
import statistics
import time

# Column names exactly as they appear in the CICIDS2017 CSV files.
# Destination Port is left out on purpose: a model that learns "port 80 means
# DoS" does not work on a different network.
FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
]

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def parse_packet(pkt):
    """Read the fields we need from a scapy packet. Returns None for non-IP."""
    from scapy.all import IP, TCP, UDP

    if IP not in pkt:
        return None
    ip = pkt[IP]
    info = {
        "ts": float(pkt.time),
        "src": ip.src,
        "dst": ip.dst,
        "proto": int(ip.proto),
        "sport": 0,
        "dport": 0,
        "flags": 0,
        "win": -1,
        "payload": 0,
    }
    if TCP in pkt:
        tcp = pkt[TCP]
        info["sport"], info["dport"] = int(tcp.sport), int(tcp.dport)
        info["flags"] = int(tcp.flags)
        info["win"] = int(tcp.window)
        info["payload"] = len(bytes(tcp.payload))
    elif UDP in pkt:
        udp = pkt[UDP]
        info["sport"], info["dport"] = int(udp.sport), int(udp.dport)
        info["payload"] = len(bytes(udp.payload))
    else:
        info["payload"] = len(bytes(ip.payload))
    return info


def _std(values):
    return statistics.stdev(values) if len(values) > 1 else 0.0


def _mean(values):
    return sum(values) / len(values) if values else 0.0


def _iats(times):
    return [(b - a) * 1e6 for a, b in zip(times, times[1:])]


class Flow:
    def __init__(self, p):
        self.src, self.dst = p["src"], p["dst"]
        self.sport, self.dport, self.proto = p["sport"], p["dport"], p["proto"]
        self.first = self.last = p["ts"]
        self.fwd_len, self.bwd_len = [], []
        self.all_times, self.fwd_times, self.bwd_times = [], [], []
        self.flag_counts = {FIN: 0, SYN: 0, RST: 0, PSH: 0, ACK: 0, URG: 0}
        self.init_win_fwd = -1
        self.init_win_bwd = -1
        self.fin_seen = 0
        self.closed = False
        self.add(p)

    def is_forward(self, p):
        return p["src"] == self.src and p["sport"] == self.sport

    def add(self, p):
        self.last = p["ts"]
        self.all_times.append(p["ts"])
        if self.is_forward(p):
            self.fwd_len.append(p["payload"])
            self.fwd_times.append(p["ts"])
            if self.init_win_fwd == -1 and p["proto"] == 6:
                self.init_win_fwd = p["win"]
        else:
            self.bwd_len.append(p["payload"])
            self.bwd_times.append(p["ts"])
            if self.init_win_bwd == -1 and p["proto"] == 6:
                self.init_win_bwd = p["win"]
        for bit in self.flag_counts:
            if p["flags"] & bit:
                self.flag_counts[bit] += 1
        # A TCP flow ends on a reset or once both sides sent FIN.
        if p["flags"] & RST:
            self.closed = True
        if p["flags"] & FIN:
            self.fin_seen += 1
            if self.fin_seen >= 2:
                self.closed = True

    def features(self):
        lengths = self.fwd_len + self.bwd_len
        duration_us = (self.last - self.first) * 1e6
        seconds = duration_us / 1e6
        flow_iat = _iats(self.all_times)
        fwd_iat = _iats(self.fwd_times)
        bwd_iat = _iats(self.bwd_times)
        total_bytes = sum(lengths)
        n = len(lengths)
        return {
            "Flow Duration": duration_us,
            "Total Fwd Packets": len(self.fwd_len),
            "Total Backward Packets": len(self.bwd_len),
            "Total Length of Fwd Packets": sum(self.fwd_len),
            "Total Length of Bwd Packets": sum(self.bwd_len),
            "Fwd Packet Length Max": max(self.fwd_len, default=0),
            "Fwd Packet Length Min": min(self.fwd_len, default=0),
            "Fwd Packet Length Mean": _mean(self.fwd_len),
            "Fwd Packet Length Std": _std(self.fwd_len),
            "Bwd Packet Length Max": max(self.bwd_len, default=0),
            "Bwd Packet Length Min": min(self.bwd_len, default=0),
            "Bwd Packet Length Mean": _mean(self.bwd_len),
            "Bwd Packet Length Std": _std(self.bwd_len),
            # The dataset has infinity when the duration is 0. We use 0 in
            # both training and live detection so the two match.
            "Flow Bytes/s": total_bytes / seconds if seconds > 0 else 0.0,
            "Flow Packets/s": n / seconds if seconds > 0 else 0.0,
            "Flow IAT Mean": _mean(flow_iat),
            "Flow IAT Std": _std(flow_iat),
            "Flow IAT Max": max(flow_iat, default=0),
            "Flow IAT Min": min(flow_iat, default=0),
            "Fwd IAT Total": sum(fwd_iat),
            "Fwd IAT Mean": _mean(fwd_iat),
            "Bwd IAT Total": sum(bwd_iat),
            "Bwd IAT Mean": _mean(bwd_iat),
            "FIN Flag Count": self.flag_counts[FIN],
            "SYN Flag Count": self.flag_counts[SYN],
            "RST Flag Count": self.flag_counts[RST],
            "PSH Flag Count": self.flag_counts[PSH],
            "ACK Flag Count": self.flag_counts[ACK],
            "URG Flag Count": self.flag_counts[URG],
            "Min Packet Length": min(lengths, default=0),
            "Max Packet Length": max(lengths, default=0),
            "Packet Length Mean": _mean(lengths),
            "Average Packet Size": total_bytes / n if n else 0.0,
            "Init_Win_bytes_forward": self.init_win_fwd,
            "Init_Win_bytes_backward": self.init_win_bwd,
        }

    def summary(self):
        return {
            "src": self.src,
            "dst": self.dst,
            "sport": self.sport,
            "dport": self.dport,
            "proto": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(self.proto, str(self.proto)),
            "packets": len(self.all_times),
            "first": self.first,
            "last": self.last,
        }


class FlowTable:
    """Keeps open flows and hands back the ones that have finished."""

    def __init__(self, idle_timeout=3.0, active_timeout=60.0):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.flows = {}

    @staticmethod
    def key(p):
        a = (p["src"], p["sport"])
        b = (p["dst"], p["dport"])
        return (min(a, b), max(a, b), p["proto"])

    def add(self, p):
        """Add one packet. Returns a list of flows that finished because of it."""
        done = []
        k = self.key(p)
        flow = self.flows.get(k)
        if flow is not None and p["ts"] - flow.first > self.active_timeout:
            done.append(self.flows.pop(k))
            flow = None
        if flow is None:
            flow = Flow(p)
            self.flows[k] = flow
        else:
            flow.add(p)
        if flow.closed:
            done.append(self.flows.pop(k))
        return done

    def expire(self, now=None, all_flows=False):
        """Return flows that have been quiet for longer than the idle timeout."""
        now = time.time() if now is None else now
        done = []
        for k in list(self.flows):
            f = self.flows[k]
            if all_flows or now - f.last > self.idle_timeout:
                done.append(self.flows.pop(k))
        return done
