# pcap-sentry

A small network intrusion detector that reads a packet capture and reports three common attacks. Python standard library only; the pcap, Ethernet, ARP, IPv4 and TCP parsing is done by hand with `struct`.

*Détection de scans de ports, de SYN floods et d'ARP spoofing à partir d'une capture réseau.*

| Alert | Rule | MITRE ATT&CK |
|---|---|---|
| `port_scan` | one source sends SYNs to 15+ ports of one host within 10 s | T1046 |
| `syn_flood` | 100+ SYNs to one service within 10 s, 80% or more never completed | T1498.001 |
| `arp_spoofing` | one IP address claimed by more than one MAC address | T1557.002 |

## Demo

![Animated terminal demo](docs/demo.gif)

The demo first writes a synthetic capture that mixes normal handshakes with three attacks, then analyses it.

1. **Port scan:** `198.51.100.7` sends SYNs to many ports on one server. A normal client uses one or two.
2. **SYN flood:** hundreds of connections are opened and never completed, which can exhaust the server's connection queue.
3. **ARP spoofing:** two MAC addresses both claim `192.0.2.1`. An attacker does this to receive traffic meant for the gateway.

The normal handshakes raise no alert, because they are completed with an ACK and use one port.

<details><summary>Still image of the full output</summary>

![Program output](docs/output.png)

</details>

## How it works

```mermaid
flowchart LR
  A[pcap file] --> B[Parse Ethernet, ARP, IPv4, TCP]
  B --> C[ARP: one IP, several MACs?]
  B --> D[SYNs: many ports from one source?]
  B --> E[SYNs: many half-open to one service?]
  C --> F[Alerts]
  D --> F
  E --> F
```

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
