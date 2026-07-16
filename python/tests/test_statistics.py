"""
test_statistics.py

Tests for the extended StatisticsCollector behaviour

Covers IPv4/IPv6 counting, packet size bucketing, packet-timestamp-anchored
bandwidth sampling (so pcap replay works regardless of capture age), and the
bandwidth alert threshold callback.

Connects to:
  statistics.py - StatisticsCollector under test
  models.py - PacketInfo, Protocol, BandwidthSample
  constants.py - SizeHistogram bins
"""

from netanal.constants import SizeHistogram
from netanal.models import PacketInfo, Protocol
from netanal.statistics import StatisticsCollector


def _pkt(size, ts=0.0, ip_version=4, protocol=Protocol.TCP):
    """
    Build a minimal PacketInfo with a given size, time, and IP version
    """
    return PacketInfo(
        timestamp=ts,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol=protocol,
        size=size,
        ip_version=ip_version,
    )


class TestIpVersionCounts:
    """
    Tests for IPv4/IPv6 accounting
    """
    def test_counts_split_by_version(self):
        collector = StatisticsCollector()
        collector.start()
        for _ in range(3):
            collector.record_packet(_pkt(100, ip_version=4))
        collector.record_packet(_pkt(100, ip_version=6))
        stats = collector.get_statistics()
        assert stats.ipv4_packets == 3
        assert stats.ipv6_packets == 1
        pct = stats.get_ip_version_percentages()
        assert pct["IPv4"] == 75.0
        assert pct["IPv6"] == 25.0


class TestSizeDistribution:
    """
    Tests for the packet size histogram buckets
    """
    def test_size_bucketing(self):
        collector = StatisticsCollector()
        collector.start()
        collector.record_packet(_pkt(40))     # -> 64 bucket
        collector.record_packet(_pkt(64))     # -> 64 bucket
        collector.record_packet(_pkt(100))    # -> 128 bucket
        collector.record_packet(_pkt(20000))  # -> last bucket (clamped)
        stats = collector.get_statistics()
        assert stats.size_distribution[64] == 2
        assert stats.size_distribution[128] == 1
        assert stats.size_distribution[SizeHistogram.BINS[-1]] == 1


class TestBandwidthSampling:
    """
    Tests for packet-timestamp-anchored bandwidth sampling
    """
    def test_sampling_uses_packet_timestamps(self):
        # timestamps far in the past must still produce samples on replay
        collector = StatisticsCollector(bandwidth_interval=1.0)
        collector.start()
        for i in range(10):
            collector.record_packet(_pkt(1000, ts=1000.0 + i * 0.5))
        stats = collector.get_statistics()
        assert len(stats.bandwidth_samples) >= 3
        assert stats.duration_seconds > 0


class TestBandwidthAlert:
    """
    Tests for the bandwidth alert threshold callback
    """
    def test_alert_fires_above_threshold(self):
        fired = []
        collector = StatisticsCollector(
            bandwidth_interval=1.0,
            alert_threshold_bps=5000.0,
            on_alert=fired.append,
        )
        collector.start()
        # ~10000 B/s over the first second -> should exceed 5000 B/s
        for i in range(20):
            collector.record_packet(_pkt(1000, ts=1000.0 + i * 0.1))
        stats = collector.get_statistics()
        assert fired, "alert callback should have fired"
        assert stats.bandwidth_alerts
        assert all(s.bytes_per_second > 5000.0 for s in stats.bandwidth_alerts)

    def test_no_alert_below_threshold(self):
        fired = []
        collector = StatisticsCollector(
            bandwidth_interval=1.0,
            alert_threshold_bps=1_000_000.0,
            on_alert=fired.append,
        )
        collector.start()
        for i in range(10):
            collector.record_packet(_pkt(100, ts=1000.0 + i * 0.5))
        assert fired == []
        assert collector.get_statistics().bandwidth_alerts == []
