#!/usr/bin/env python3
"""Detect port scans, SYN floods and ARP spoofing in a pcap file (stdlib only)."""
import argparse
import json
import socket
import struct
import sys
from collections import defaultdict, deque

SYN, ACK = 0x02, 0x10


def read_pcap(path):
    """Yield (timestamp, frame) from a classic pcap file with Ethernet framing."""
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise ValueError("file too short to be a pcap")
        magic = header[:4]
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
            b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
        }
        if magic not in formats:
            raise ValueError("not a classic pcap file (pcapng is not supported)")
        endian, scale = formats[magic]
        if struct.unpack(endian + "I", header[20:24])[0] != 1:
            raise ValueError("only Ethernet captures are supported")
        while True:
            record = f.read(16)
            if len(record) < 16:
                return
            sec, frac, length, _ = struct.unpack(endian + "IIII", record)
            frame = f.read(length)
            if len(frame) < length:
                return
            yield sec + frac * scale, frame


def parse_frame(frame):
    """Return a dict for ARP replies/requests and TCP segments, otherwise None."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if ethertype == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN tag
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    data = frame[offset:]
    if ethertype == 0x0806 and len(data) >= 28:
        return {"kind": "arp", "mac": data[8:14].hex(":"), "ip": socket.inet_ntoa(data[14:18])}
    if ethertype != 0x0800 or len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    fragment_offset = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    if data[9] != 6 or fragment_offset or len(data) < ihl + 14:
        return None
    sport, dport = struct.unpack("!HH", data[ihl:ihl + 4])
    return {"kind": "tcp", "src": socket.inet_ntoa(data[12:16]), "dst": socket.inet_ntoa(data[16:20]),
            "sport": sport, "dport": dport, "flags": data[ihl + 13]}


def analyse(packets, window=10.0, scan_ports=15, flood_syns=100):
    """Run all detectors over (timestamp, frame) pairs and return alerts."""
    alerts = []
    reported = set()
    arp_table = defaultdict(set)
    probes = defaultdict(deque)   # (src, dst) -> (time, port)
    syns = defaultdict(deque)     # (dst, port) -> (time, src, sport)
    completed = set()             # (src, sport, dst, port) handshakes that got an ACK

    def alert(key, severity, kind, detail, when):
        if key not in reported:
            reported.add(key)
            alerts.append({"time": round(when, 3), "severity": severity, "type": kind, "detail": detail})

    for when, frame in packets:
        p = parse_frame(frame)
        if not p:
            continue
        if p["kind"] == "arp":
            if p["ip"] == "0.0.0.0":
                continue
            arp_table[p["ip"]].add(p["mac"])
            if len(arp_table[p["ip"]]) > 1:
                alert(("arp", p["ip"]), "high", "arp_spoofing",
                      f"{p['ip']} claimed by {', '.join(sorted(arp_table[p['ip']]))}", when)
            continue

        flow = (p["src"], p["sport"], p["dst"], p["dport"])
        if p["flags"] & ACK and not p["flags"] & SYN:
            completed.add(flow)
        if p["flags"] & (SYN | ACK) != SYN:
            continue
        completed.discard(flow)

        q = probes[(p["src"], p["dst"])]
        q.append((when, p["dport"]))
        while q and when - q[0][0] > window:
            q.popleft()
        ports = {port for _, port in q}
        if len(ports) >= scan_ports:
            alert(("scan", p["src"], p["dst"]), "medium", "port_scan",
                  f"{p['src']} probed {len(ports)} ports on {p['dst']} within {window:g}s", when)

        s = syns[(p["dst"], p["dport"])]
        s.append((when, p["src"], p["sport"]))
        while s and when - s[0][0] > window:
            s.popleft()
        if len(s) >= flood_syns:
            half_open = sum((src, sport, p["dst"], p["dport"]) not in completed for _, src, sport in s)
            if half_open >= 0.8 * len(s):
                alert(("flood", p["dst"], p["dport"]), "high", "syn_flood",
                      f"{half_open} half-open connections to {p['dst']}:{p['dport']} within {window:g}s", when)
    return alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap")
    parser.add_argument("--window", type=float, default=10.0, help="time window in seconds")
    parser.add_argument("--scan-ports", type=int, default=15, help="distinct ports that count as a scan")
    parser.add_argument("--flood-syns", type=int, default=100, help="SYNs that count as a flood")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)
    try:
        alerts = analyse(read_pcap(args.pcap), args.window, args.scan_ports, args.flood_syns)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(alerts, indent=2))
    elif not alerts:
        print("No alerts.")
    else:
        for a in alerts:
            print(f"[{a['severity'].upper():6}] {a['type']:13} {a['detail']}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
