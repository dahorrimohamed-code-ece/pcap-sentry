# pcap-sentry

A small network intrusion detector that reads a packet capture and reports three common attacks. Python standard library only; the pcap, Ethernet, ARP, IPv4 and TCP parsing is done by hand with `struct`.

*Détection de scans de ports, de SYN floods et d'ARP spoofing à partir d'une capture réseau.*

| Alert | Rule | MITRE ATT&CK |
|---|---|---|
| `port_scan` | one source sends SYNs to 15+ ports of one host within 10 s | T1046 |
| `syn_flood` | 100+ SYNs to one service within 10 s, 80% or more never completed | T1498.001 |
| `arp_spoofing` | one IP address claimed by more than one MAC address | T1557.002 |

## Use

```bash
python3 make_sample.py                 # writes a synthetic sample.pcap
python3 pcap_sentry.py sample.pcap     # add --json for machine-readable output
python3 -m unittest -v
```

Exit code: `0` no alerts, `1` alerts, `2` unreadable file.

To analyse your own traffic: `sudo tcpdump -i eth0 -w capture.pcap` (only on networks you are allowed to monitor).

## Limits

- Classic pcap with Ethernet framing only (no pcapng). Convert with `editcap -F pcap in.pcapng out.pcap`.
- IPv4 and TCP only; UDP scans and IPv6 are not covered.
- Thresholds are heuristics. A DHCP change or a failover pair can look like ARP spoofing.
- Each alert is raised once per source/target pair.
