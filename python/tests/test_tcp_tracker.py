"""
test_tcp_tracker.py

Tests for TCP connection tracking and port-scan detection

Covers handshake progression to ESTABLISHED, detection of incomplete
handshakes, RST handling, longest-lived ordering, and SYN-scan detection
including the SYN/ACK-completed exclusion.

Connects to:
  tcp_tracker.py - TCPTracker under test
  models.py - builds PacketInfo inputs
  constants.py - TCPFlags for constructing flag bitmasks
"""

from netanal.constants import TCPFlags
from netanal.models import PacketInfo, Protocol
from netanal.tcp_tracker import TCPState, TCPTracker


def _pkt(src_ip, src_port, dst_ip, dst_port, flags, ts=0.0, size=60):
    """
    Build a minimal TCP PacketInfo with the given flags
    """
    return PacketInfo(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=Protocol.TCP,
        size=size,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=flags,
    )


class TestHandshake:
    """
    Tests for connection state progression
    """
    def test_full_handshake_reaches_established(self):
        tracker = TCPTracker()
        tracker.process_packet(_pkt("10.0.0.1", 5000, "10.0.0.2", 80, TCPFlags.SYN, ts=1.0))
        tracker.process_packet(_pkt("10.0.0.2", 80, "10.0.0.1", 5000, TCPFlags.SYN | TCPFlags.ACK, ts=1.1))
        tracker.process_packet(_pkt("10.0.0.1", 5000, "10.0.0.2", 80, TCPFlags.ACK, ts=1.2))

        established = tracker.established_connections()
        assert len(established) == 1
        assert established[0].state == TCPState.ESTABLISHED
        assert established[0].is_complete_handshake

    def test_incomplete_handshake_detected(self):
        tracker = TCPTracker()
        tracker.process_packet(_pkt("10.0.0.1", 5000, "10.0.0.2", 80, TCPFlags.SYN))
        incomplete = tracker.incomplete_handshakes()
        assert len(incomplete) == 1
        assert not incomplete[0].synack_seen

    def test_rst_marks_reset(self):
        tracker = TCPTracker()
        tracker.process_packet(_pkt("10.0.0.1", 5000, "10.0.0.2", 80, TCPFlags.SYN))
        tracker.process_packet(_pkt("10.0.0.2", 80, "10.0.0.1", 5000, TCPFlags.RST | TCPFlags.ACK))
        conns = tracker.connections()
        assert conns[0].state == TCPState.RESET
        # a reset connection is not counted as an incomplete handshake
        assert tracker.incomplete_handshakes() == []

    def test_longest_lived_ordering(self):
        tracker = TCPTracker()
        tracker.process_packet(_pkt("a", 1, "b", 80, TCPFlags.SYN, ts=0.0))
        tracker.process_packet(_pkt("a", 1, "b", 80, TCPFlags.ACK, ts=10.0))
        tracker.process_packet(_pkt("c", 2, "d", 80, TCPFlags.SYN, ts=0.0))
        tracker.process_packet(_pkt("c", 2, "d", 80, TCPFlags.ACK, ts=2.0))
        longest = tracker.longest_lived(limit=2)
        assert longest[0].duration == 10.0
        assert longest[1].duration == 2.0


class TestPortScanDetection:
    """
    Tests for detect_port_scans
    """
    def test_syn_scan_flagged(self):
        tracker = TCPTracker()
        for port in range(1, 21):
            tracker.process_packet(
                _pkt("10.0.0.66", 44444, "10.0.0.9", port, TCPFlags.SYN, ts=port * 0.01)
            )
        scans = tracker.detect_port_scans(min_ports=15, window_seconds=10.0)
        assert len(scans) == 1
        assert scans[0].source_ip == "10.0.0.66"
        assert scans[0].port_count == 20

    def test_below_threshold_not_flagged(self):
        tracker = TCPTracker()
        for port in range(1, 6):
            tracker.process_packet(
                _pkt("10.0.0.66", 44444, "10.0.0.9", port, TCPFlags.SYN, ts=port * 0.01)
            )
        assert tracker.detect_port_scans(min_ports=15) == []

    def test_completed_handshakes_excluded_from_scan(self):
        tracker = TCPTracker()
        # 20 ports probed, but every one answers with SYN/ACK (legit)
        for port in range(1, 21):
            tracker.process_packet(
                _pkt("10.0.0.5", 44444, "10.0.0.9", port, TCPFlags.SYN, ts=port * 0.01)
            )
            tracker.process_packet(
                _pkt("10.0.0.9", port, "10.0.0.5", 44444, TCPFlags.SYN | TCPFlags.ACK, ts=port * 0.01 + 0.001)
            )
        assert tracker.detect_port_scans(min_ports=15) == []

    def test_slow_scan_outside_window_not_flagged(self):
        tracker = TCPTracker()
        for port in range(1, 21):
            tracker.process_packet(
                _pkt("10.0.0.66", 44444, "10.0.0.9", port, TCPFlags.SYN, ts=port * 100.0)
            )
        assert tracker.detect_port_scans(min_ports=15, window_seconds=10.0) == []


class TestNonTcpIgnored:
    """
    Tests that non-TCP packets are ignored
    """
    def test_packet_without_flags_ignored(self):
        tracker = TCPTracker()
        udp = PacketInfo(
            timestamp=0.0,
            src_ip="a",
            dst_ip="b",
            protocol=Protocol.UDP,
            size=60,
            src_port=53,
            dst_port=53,
        )
        tracker.process_packet(udp)
        assert tracker.connections() == []
