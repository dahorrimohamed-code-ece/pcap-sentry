import os
import tempfile
import unittest

from make_sample import ACK, SYN, sample_packets, tcp, write_pcap
from pcap_sentry import analyse, read_pcap


class DetectionTests(unittest.TestCase):
    def test_sample_capture_raises_each_alert_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "sample.pcap")
            write_pcap(path, sample_packets())
            kinds = sorted(a["type"] for a in analyse(read_pcap(path)))
        self.assertEqual(kinds, ["arp_spoofing", "port_scan", "syn_flood"])

    def test_completed_handshakes_are_not_a_flood(self):
        packets = []
        for i in range(200):
            packets.append((i * 0.01, tcp("192.0.2.10", "192.0.2.80", 30000 + i, 443, SYN)))
            packets.append((i * 0.01 + 0.001, tcp("192.0.2.10", "192.0.2.80", 30000 + i, 443, ACK)))
        # The newest SYN has no ACK yet, which is normal and must not trigger.
        self.assertEqual(analyse(packets), [])

    def test_slow_probes_stay_under_the_window(self):
        packets = [(i * 30, tcp("198.51.100.7", "192.0.2.80", 5000, 20 + i, SYN)) for i in range(30)]
        self.assertEqual(analyse(packets), [])

    def test_truncated_frames_are_ignored(self):
        self.assertEqual(analyse([(0, b""), (1, b"\x00" * 20)]), [])


if __name__ == "__main__":
    unittest.main()
