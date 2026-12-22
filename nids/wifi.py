"""Wi-Fi networks around the laptop (Windows only).

The Wi-Fi card can list the networks it hears, like the Wi-Fi menu does. It
cannot read their traffic: they are encrypted, and most laptop cards (this
one included) have no monitor mode. So this only reports each network's name,
security, signal and channel, and warns about things that look wrong:

- an open network (no password): anyone nearby can read its traffic,
- old, broken security (WEP or the first WPA),
- an "evil twin": an access point that copies the name of a real network but
  uses different security (usually none), to trick devices into joining it.

It calls the Windows WLAN API (wlanapi.dll) directly, so it works whatever the
language of Windows is, and it reads the security of every access point from
its beacon, not only of the network as a whole.
"""
import ctypes
import os
import threading
import time
from ctypes import wintypes as wt


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wt.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", wt.DWORD)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wt.DWORD), ("dwIndex", wt.DWORD),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [("uRateSetLength", wt.ULONG), ("usRateSet", wt.USHORT * 126)]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID), ("uPhyId", wt.ULONG), ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", ctypes.c_int), ("dot11BssPhyType", ctypes.c_int), ("lRssi", ctypes.c_long),
        ("uLinkQuality", wt.ULONG), ("bInRegDomain", ctypes.c_ubyte), ("usBeaconPeriod", wt.USHORT),
        ("ullTimestamp", ctypes.c_ulonglong), ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", wt.USHORT), ("ulChCenterFrequency", wt.ULONG),
        ("wlanRateSet", WLAN_RATE_SET), ("ulIeOffset", wt.ULONG), ("ulIeSize", wt.ULONG),
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [("dwTotalSize", wt.DWORD), ("dwNumberOfItems", wt.DWORD),
                ("wlanBssEntries", WLAN_BSS_ENTRY * 1)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID), ("dot11BssType", ctypes.c_int), ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", ctypes.c_int), ("uDot11PhyIndex", wt.ULONG), ("wlanSignalQuality", wt.ULONG),
                ("ulRxRate", wt.ULONG), ("ulTxRate", wt.ULONG)]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("bSecurityEnabled", wt.BOOL), ("bOneXEnabled", wt.BOOL),
                ("dot11AuthAlgorithm", ctypes.c_int), ("dot11CipherAlgorithm", ctypes.c_int)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("isState", wt.DWORD), ("wlanConnectionMode", ctypes.c_int),
                ("strProfileName", ctypes.c_wchar * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES)]


_api = None
_lock = threading.Lock()
_last_scan = {}  # interface GUID -> time of the last scan request
_last_good = {"aps": [], "time": 0.0}  # the last list that was not empty
SCAN_EVERY = 10.0  # seconds between scan requests
WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7
DOT11_BSS_TYPE_ANY = 3
ERROR_ACCESS_DENIED = 5
ERROR_SERVICE_NOT_ACTIVE = 1062


def _load():
    global _api
    if _api is None:
        api = ctypes.WinDLL("wlanapi.dll")
        P = ctypes.POINTER
        api.WlanOpenHandle.argtypes = [wt.DWORD, ctypes.c_void_p, P(wt.DWORD), P(wt.HANDLE)]
        api.WlanCloseHandle.argtypes = [wt.HANDLE, ctypes.c_void_p]
        api.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        api.WlanEnumInterfaces.argtypes = [wt.HANDLE, ctypes.c_void_p, P(P(WLAN_INTERFACE_INFO_LIST))]
        api.WlanScan.argtypes = [wt.HANDLE, P(GUID), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        api.WlanGetNetworkBssList.argtypes = [wt.HANDLE, P(GUID), ctypes.c_void_p, ctypes.c_int, wt.BOOL,
                                              ctypes.c_void_p, P(P(WLAN_BSS_LIST))]
        api.WlanQueryInterface.argtypes = [wt.HANDLE, P(GUID), ctypes.c_int, ctypes.c_void_p, P(wt.DWORD),
                                           P(P(WLAN_CONNECTION_ATTRIBUTES)), ctypes.c_void_p]
        for f in (api.WlanOpenHandle, api.WlanCloseHandle, api.WlanEnumInterfaces, api.WlanScan,
                  api.WlanGetNetworkBssList, api.WlanQueryInterface):
            f.restype = wt.DWORD
        _api = api
    return _api


def _mac(b):
    return ":".join(f"{x:02x}" for x in bytes(b))


def _ssid(s):
    return bytes(s.ucSSID[: s.uSSIDLength]).decode("utf-8", "replace")


def _channel(khz):
    mhz = khz // 1000
    if mhz == 2484:
        return 14, "2.4 GHz"
    if 2400 <= mhz < 2500:
        return (mhz - 2407) // 5, "2.4 GHz"
    if 5000 <= mhz < 5925:
        return (mhz - 5000) // 5, "5 GHz"
    if 5925 <= mhz < 7200:
        return (mhz - 5950) // 5, "6 GHz"
    return None, ""


def _akm_suites(rsn):
    """The key-management types listed in an RSN (WPA2/WPA3) element."""
    try:
        p = 6  # version (2 bytes) and group cipher (4 bytes)
        n = int.from_bytes(rsn[p:p + 2], "little")
        p += 2 + 4 * n
        m = int.from_bytes(rsn[p:p + 2], "little")
        p += 2
        return {rsn[p + 4 * k + 3] for k in range(m) if rsn[p + 4 * k:p + 4 * k + 3] == b"\x00\x0f\xac"}
    except IndexError:
        return set()


def security(capability, ies):
    """(label, level) of one access point, read from its beacon.

    level is "ok", "weak" (WEP or the first WPA, both broken) or "open".
    """
    rsn = wpa = None
    i = 0
    while i + 2 <= len(ies):
        eid, length = ies[i], ies[i + 1]
        body = ies[i + 2:i + 2 + length]
        i += 2 + length
        if eid == 48:
            rsn = body
        elif eid == 221 and body[:4] == b"\x00\x50\xf2\x01":
            wpa = body
    if rsn is not None:
        akm = _akm_suites(rsn)
        if akm & {1, 3, 5, 11, 12, 13}:
            return "WPA2/WPA3-Enterprise", "ok"
        if akm & {8, 9} and akm & {2, 6}:
            return "WPA2/WPA3-Personal", "ok"
        if akm & {8, 9}:
            return "WPA3-Personal", "ok"
        if akm & {18}:
            return "Enhanced Open (encrypted)", "ok"
        return "WPA2-Personal", "ok"
    if wpa is not None:
        return "WPA (old, broken)", "weak"
    if capability & 0x10:  # privacy bit with no WPA element means WEP
        return "WEP (broken)", "weak"
    return "Open (no password)", "open"


def _read():
    """Ask Windows for every access point it hears. Returns (aps, connected)."""
    api = _load()
    handle = wt.HANDLE()
    version = wt.DWORD()
    rc = api.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle))
    if rc == ERROR_SERVICE_NOT_ACTIVE:
        raise RuntimeError("The Windows Wi-Fi service (WLAN AutoConfig) is not running.")
    if rc:
        raise RuntimeError(f"Could not open the Wi-Fi service (error {rc}).")
    aps, connected = [], None
    try:
        ifaces = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        if api.WlanEnumInterfaces(handle, None, ctypes.byref(ifaces)):
            raise RuntimeError("Could not list the Wi-Fi adapters.")
        try:
            n = ifaces.contents.dwNumberOfItems
            infos = ctypes.cast(ctypes.addressof(ifaces.contents.InterfaceInfo),
                                ctypes.POINTER(WLAN_INTERFACE_INFO))
            guids = [GUID.from_buffer_copy(infos[k].InterfaceGuid) for k in range(n)]
        finally:
            api.WlanFreeMemory(ifaces)
        if not guids:
            raise RuntimeError("This computer has no Wi-Fi adapter.")

        for guid in guids:
            conn =ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)()
            size = wt.DWORD()
            if api.WlanQueryInterface(handle, ctypes.byref(guid), WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                                      None, ctypes.byref(size), ctypes.byref(conn), None) == 0:
                a = conn.contents.wlanAssociationAttributes
                connected = {"ssid": _ssid(a.dot11Ssid), "bssid": _mac(a.dot11Bssid)}
                api.WlanFreeMemory(conn)

            bss = ctypes.POINTER(WLAN_BSS_LIST)()
            rc = api.WlanGetNetworkBssList(handle, ctypes.byref(guid), None, DOT11_BSS_TYPE_ANY, False,
                                           None, ctypes.byref(bss))
            if rc == ERROR_ACCESS_DENIED:
                raise RuntimeError("Windows blocked the Wi-Fi list. Turn on Location in Windows Settings "
                                   "(Privacy > Location) and let desktop apps use it.")
            if rc:
                continue
            try:
                count = bss.contents.dwNumberOfItems
                entries = ctypes.cast(ctypes.addressof(bss.contents.wlanBssEntries),
                                      ctypes.POINTER(WLAN_BSS_ENTRY))
                for k in range(count):
                    e = entries[k]
                    ies = ctypes.string_at(ctypes.addressof(e) + e.ulIeOffset, e.ulIeSize)
                    label, level = security(e.usCapabilityInformation, ies)
                    channel, band = _channel(e.ulChCenterFrequency)
                    aps.append({
                        "ssid": _ssid(e.dot11Ssid),
                        "bssid": _mac(e.dot11Bssid),
                        "signal": int(e.uLinkQuality),
                        "rssi": int(e.lRssi),
                        "channel": channel,
                        "band": band,
                        "security": label,
                        "level": level,
                    })
            finally:
                api.WlanFreeMemory(bss)

            # Ask for a fresh scan now and then, after reading: while a scan
            # runs, Windows empties the list. The results arrive a few seconds
            # later, so the next read shows them.
            key = bytes(guid)
            if time.time() - _last_scan.get(key, 0) >= SCAN_EVERY:
                _last_scan[key] = time.time()
                api.WlanScan(handle, ctypes.byref(guid), None, None, None)
    finally:
        api.WlanCloseHandle(handle, None)
    return aps, connected


def _same_device(a, b):
    """Two BSSIDs from one router, such as its 2.4 GHz and 5 GHz radios."""
    return a[:14] == b[:14]  # first five bytes match


def analyse(aps, connected):
    """Group access points into networks and list warnings."""
    groups = {}
    for ap in aps:
        groups.setdefault((ap["ssid"], ap["security"]), []).append(ap)

    networks = []
    for (ssid, label), members in groups.items():
        best = max(members, key=lambda a: a["signal"])
        networks.append({
            "ssid": ssid,
            "hidden": not ssid.strip("\x00 "),
            "security": label,
            "level": best["level"],
            "signal": best["signal"],
            "channels": sorted({a["channel"] for a in members if a["channel"] is not None}),
            "bands": sorted({a["band"] for a in members if a["band"]}),
            "aps": len(members),
            "connected": bool(connected) and any(a["bssid"] == connected["bssid"] for a in members),
        })
    networks.sort(key=lambda n: (not n["connected"], n["hidden"], -n["signal"]))

    warnings = []
    by_name = {}
    for ap in aps:
        if ap["ssid"].strip("\x00 "):
            by_name.setdefault(ap["ssid"], []).append(ap)

    mine = None
    if connected:
        mine = next((a for a in aps if a["bssid"] == connected["bssid"]), None)

    for name, members in by_name.items():
        labels = {a["security"] for a in members}
        is_mine = bool(connected) and name == connected["ssid"]
        if is_mine and mine:
            fakes = [a for a in members if a["security"] != mine["security"]]
            if fakes:
                warnings.append({"level": "high", "ssid": name, "text":
                                 f"Possible evil twin: {len(fakes)} access point(s) use the name of your network "
                                 f"but with {', '.join(sorted({a['security'] for a in fakes}))} instead of "
                                 f"{mine['security']} ({', '.join(a['bssid'] for a in fakes)}). Do not join it."})
            others = [a for a in members if a["security"] == mine["security"]
                      and not _same_device(a["bssid"], mine["bssid"])]
            if others:
                warnings.append({"level": "info", "ssid": name, "text":
                                 f"{len(others)} other access point(s) use the name of your network with the same "
                                 "security. That is normal for a repeater or a mesh system; if you have none, "
                                 f"check them ({', '.join(a['bssid'] for a in others)})."})
        elif len(labels) > 1:
            warnings.append({"level": "medium", "ssid": name, "text":
                             f"Same name, different security ({', '.join(sorted(labels))}). "
                             "One of them could be a fake copy (evil twin)."})

    flagged = {w["ssid"] for w in warnings if w["level"] in ("high", "medium")}
    for n in networks:
        if n["hidden"] or n["ssid"] in flagged:
            continue
        if n["level"] == "open":
            warnings.append({"level": "medium", "ssid": n["ssid"], "text":
                             "Open network with no password: anyone nearby can read its traffic."})
        elif n["level"] == "weak":
            warnings.append({"level": "medium", "ssid": n["ssid"], "text":
                             f"Uses {n['security']}: its password can be cracked in minutes."})

    order = {"high": 0, "medium": 1, "info": 2}
    warnings.sort(key=lambda w: order[w["level"]])
    return networks, warnings


def scan():
    """Everything the dashboard shows about nearby Wi-Fi."""
    result = {"available": False, "error": None, "connected": None, "networks": [], "warnings": [],
              "access_points": 0, "updated": time.strftime("%H:%M:%S")}
    if os.name != "nt":
        result["error"] = "The Wi-Fi list works on Windows only."
        return result
    try:
        with _lock:
            aps, connected = _read()
            # A read during a scan comes back empty: show the last list instead.
            if aps:
                _last_good.update(aps=aps, time=time.time())
            elif time.time() - _last_good["time"] < 30:
                aps = _last_good["aps"]
    except (OSError, RuntimeError) as e:
        result["error"] = str(e)
        return result
    networks, warnings = analyse(aps, connected)
    result.update(available=True, connected=connected, networks=networks, warnings=warnings,
                  access_points=len(aps))
    return result
