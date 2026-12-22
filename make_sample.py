#!/usr/bin/env python3
"""Write a synthetic capture (documentation IP ranges only). Nothing is sent on the network."""
import socket
import struct
import sys

SYN, ACK = 0x02, 0x10


def ethernet(ethertype, payload, src="02:00:00:00:00:01"):
    return bytes.fromhex("020000000002") + bytes.fromhex(src.replace(":", "")) + struct.pack("!H", ethertype) + payload


def tcp(src, dst, sport, dport, flags):
    segment = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ethernet(0x0800, ip + segment)


def arp_reply(ip, mac):
    raw = bytes.fromhex(mac.replace(":", ""))
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + raw + socket.inet_aton(ip) + bytes(6) + socket.inet_aton("192.0.2.10")
    return ethernet(0x0806, body, mac)


def sample_packets():
    packets = []
    # Normal traffic: a few complete handshakes
    for i in range(5):
        packets.append((100 + i, tcp("192.0.2.10", "192.0.2.80", 40000 + i, 443, SYN)))
        packets.append((100.1 + i, tcp("192.0.2.10", "192.0.2.80", 40000 + i, 443, ACK)))
    # Port scan
    for i, port in enumerate(range(20, 50)):
        packets.append((200 + i * 0.05, tcp("198.51.100.7", "192.0.2.80", 51000, port, SYN)))
    # SYN flood
    for i in range(150):
        packets.append((300 + i * 0.01, tcp(f"203.0.113.{i % 250 + 1}", "192.0.2.80", 20000 + i, 80, SYN)))
    # ARP spoofing: the gateway address is claimed by a second MAC
    packets.append((400, arp_reply("192.0.2.1", "02:00:00:00:00:aa")))
    packets.append((401, arp_reply("192.0.2.1", "02:00:00:00:00:ee")))
    return packets


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for when, frame in packets:
            f.write(struct.pack("<IIII", int(when), round((when % 1) * 1e6) % 1000000, len(frame), len(frame)) + frame)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    write_pcap(out, sample_packets())
    print(f"wrote {out}")
