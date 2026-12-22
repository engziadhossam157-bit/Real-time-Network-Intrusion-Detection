"""Find the networks this computer is connected to right now.

Live capture in automatic mode uses this to follow the computer from network
to network. When you join another Wi-Fi, plug in a cable or start a VirtualBox
host-only network, the app starts watching it within a few seconds, without a
restart.

Adapters with no address, or only a 169.254.x.x address (Windows gives one to
an adapter that is unplugged or got no address from the network), are skipped.
Windows can keep an old default route for an unplugged adapter, so asking
scapy for "the default interface" can return a dead adapter. That is why the
app looks at the addresses itself.
"""
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time

_lock = threading.Lock()


def _usable(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and not (a.is_loopback or a.is_link_local or a.is_unspecified)


def internet_ip():
    """The address the computer uses to reach the internet, or None if offline.

    connect() on a UDP socket sends no packet: it only asks the system which
    route it would use.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 53))
            return s.getsockname()[0]
    except OSError:
        return None


def _subnet(conf, ip):
    """The local network an address belongs to, such as 192.168.1.0/24."""
    for route in conf.route.routes:
        net, mask, gateway, addr = route[0], route[1], route[2], route[4]
        if addr != ip or gateway != "0.0.0.0" or mask in (0, 0xFFFFFFFF):
            continue
        try:
            network = ipaddress.ip_network((net, bin(mask).count("1")), strict=False)
        except ValueError:
            continue
        if not network.is_multicast and ipaddress.ip_address(ip) in network:
            return str(network)
    return None


_PS_NAMES = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$m=@{}; Get-NetAdapter | ForEach-Object { $m[$_.Name]=$_.PhysicalMediaType };"
    "ConvertTo-Json -Compress -InputObject @(Get-NetConnectionProfile | ForEach-Object {"
    " [pscustomobject]@{a=$_.InterfaceAlias; n=$_.Name; m=$m[$_.InterfaceAlias]} })"
)
_names = {"key": None, "time": 0.0, "value": {}}


def network_names(key=None):
    """The name of each connected network, by adapter: {adapter: (name, kind)}.

    For Wi-Fi the name is the Wi-Fi network (SSID), such as "MyHomeWiFi".
    For a cable it is the name Windows gave the network, such as "Network 2".
    Asking Windows takes about a second, so the answer is kept until the
    connected adapters or their addresses change, or for 60 seconds at most.
    Only Windows is supported; elsewhere it returns nothing.
    """
    if os.name != "nt":
        return {}
    if key is not None and key == _names["key"] and time.time() - _names["time"] < 60:
        return _names["value"]
    value = {}
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_NAMES],
            capture_output=True, timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.decode("utf-8", "replace").strip()
        for p in json.loads(out or "[]"):
            kind = "Wi-Fi" if "802.11" in str(p.get("m") or "") else "Cable"
            value[p["a"]] = (p.get("n") or "", kind)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    _names.update(key=key, time=time.time(), value=value)
    return value


def _describe(conf, iface, main_ip):
    ip = getattr(iface, "ip", None) or ""
    return {
        "name": iface.name,
        "description": getattr(iface, "description", "") or iface.name,
        "ip": ip,
        "network": _subnet(conf, ip) if ip else None,
        "connected": _usable(ip),
        "internet": bool(ip) and ip == main_ip,
        "network_name": "",
        "kind": "",
    }


def all_interfaces():
    """Every capture interface, connected ones first (the internet one at the top)."""
    from scapy.all import conf

    with _lock:
        conf.ifaces.reload()
        conf.route.resync()
        main_ip = internet_ip()
        items = [_describe(conf, i, main_ip) for i in conf.ifaces.values()]
    # Windows lists extra "-0000" entries for the filter drivers bound to each
    # adapter. They are not networks, so leave them out.
    items = [i for i in items if not i["name"].endswith("-0000")]
    connected = sorted((i["name"], i["ip"]) for i in items if i["connected"])
    names = network_names(key=tuple(connected))
    for i in items:
        if i["connected"] and i["name"] in names:
            i["network_name"], i["kind"] = names[i["name"]]
    items.sort(key=lambda i: (not i["internet"], not i["connected"], i["name"].lower()))
    return items


def connected_interfaces():
    """The interfaces that have a real IPv4 address right now."""
    return [i for i in all_interfaces() if i["connected"]]


def describe(name):
    """Details of one interface by name, for the dashboard."""
    for i in all_interfaces():
        if i["name"] == name:
            return i
    return {"name": name, "description": name, "ip": "", "network": None,
            "connected": False, "internet": False, "network_name": "", "kind": ""}
