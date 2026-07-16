"""
statistics.py

Thread-safe statistics collection for packet capture analysis

StatisticsCollector is called from a background consumer thread while
the capture engine enqueues packets. All internal state is protected by
a single threading.Lock. Bandwidth samples are taken on a configurable
interval by comparing packet timestamps against the last sample time.
The collector also tracks the IPv4/IPv6 split, a packet size distribution
histogram, and fires an alert callback when a bandwidth sample exceeds a
configurable threshold.

Key exports:
  StatisticsCollector - Thread-safe accumulator that builds CaptureStatistics from PacketInfo

Connects to:
  models.py - imports BandwidthSample, CaptureStatistics, ConversationStats, EndpointStats, PacketInfo, Protocol
  constants.py - imports CaptureDefaults for the default bandwidth sample interval, SizeHistogram for bins
  capture.py - creates StatisticsCollector and calls record_packet() from the consumer thread
  main.py - creates StatisticsCollector to replay packets from a pcap file
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from collections.abc import Callable

from netanal.constants import CaptureDefaults, SizeHistogram
from netanal.models import (
    BandwidthSample,
    CaptureStatistics,
    ConversationStats,
    EndpointStats,
    PacketInfo,
    Protocol,
)


class StatisticsCollector:
    """
    Thread safe collector for packet capture statistics
    """
    def __init__(
        self,
        bandwidth_interval: float = CaptureDefaults.
        BANDWIDTH_SAMPLE_INTERVAL_SECONDS,
        alert_threshold_bps: float | None = None,
        on_alert: Callable[[BandwidthSample], None] | None = None,
    ) -> None:
        """
        Initialize statistics collector with bandwidth sampling interval

        When alert_threshold_bps is set, any bandwidth sample whose rate
        exceeds it is recorded and, if on_alert is provided, passed to that
        callback for real-time notification.
        """
        self._lock = threading.Lock()
        self._bandwidth_interval = bandwidth_interval
        self._alert_threshold_bps = alert_threshold_bps
        self._on_alert = on_alert

        self._start_time: float = 0.0
        self._last_sample_time: float = 0.0
        self._first_packet_time: float | None = None
        self._last_packet_time: float = 0.0
        self._interval_bytes: int = 0
        self._interval_packets: int = 0

        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._ipv4_packets: int = 0
        self._ipv6_packets: int = 0
        self._protocol_counts: dict[Protocol, int] = defaultdict(int)
        self._protocol_bytes: dict[Protocol, int] = defaultdict(int)
        self._endpoints: dict[str, EndpointStats] = {}
        self._conversations: dict[tuple[str, str], ConversationStats] = {}
        self._bandwidth_samples: list[BandwidthSample] = []
        self._size_distribution: dict[int, int] = defaultdict(int)
        self._bandwidth_alerts: list[BandwidthSample] = []

    def start(self) -> None:
        """
        Mark the start of a capture session
        """
        with self._lock:
            self._start_time = time.time()
            self._last_sample_time = self._start_time

    def record_packet(self, packet: PacketInfo) -> None:
        """
        Record statistics for a captured packet (thread-safe)
        """
        with self._lock:
            # Anchor bandwidth sampling to the first packet's own timestamp so
            # replayed pcaps (whose timestamps are not "now") sample correctly.
            if self._first_packet_time is None:
                self._first_packet_time = packet.timestamp
                self._last_sample_time = packet.timestamp
            self._last_packet_time = packet.timestamp

            self._total_packets += 1
            self._total_bytes += packet.size
            self._interval_packets += 1
            self._interval_bytes += packet.size

            if packet.ip_version == 4:
                self._ipv4_packets += 1
            elif packet.ip_version == 6:
                self._ipv6_packets += 1

            self._protocol_counts[packet.protocol] += 1
            self._protocol_bytes[packet.protocol] += packet.size
            self._size_distribution[self._get_size_bucket(packet.size)] += 1

            self._update_endpoint(packet.src_ip, sent_bytes=packet.size)
            self._update_endpoint(
                packet.dst_ip,
                received_bytes=packet.size
            )

            self._update_conversation(
                packet.src_ip,
                packet.dst_ip,
                packet.size
            )

            self._check_bandwidth_sample(packet.timestamp)

    def _update_endpoint(
        self,
        ip_address: str,
        sent_bytes: int = 0,
        received_bytes: int = 0,
    ) -> None:
        """
        Update statistics for a network endpoint
        """
        if ip_address not in self._endpoints:
            self._endpoints[ip_address] = EndpointStats(
                ip_address=ip_address
            )

        endpoint = self._endpoints[ip_address]
        if sent_bytes > 0:
            endpoint.packets_sent += 1
            endpoint.bytes_sent += sent_bytes
        if received_bytes > 0:
            endpoint.packets_received += 1
            endpoint.bytes_received += received_bytes

    def _update_conversation(
        self,
        src_ip: str,
        dst_ip: str,
        size: int,
    ) -> None:
        """
        Update statistics for a conversation between two endpoints
        """
        key = tuple(sorted([src_ip, dst_ip]))
        conv_key = (key[0], key[1])

        if conv_key not in self._conversations:
            self._conversations[conv_key] = ConversationStats(
                endpoint_a=conv_key[0],
                endpoint_b=conv_key[1],
            )

        conv = self._conversations[conv_key]
        conv.packets += 1
        conv.bytes_total += size

    def _get_size_bucket(self, size: int) -> int:
        """
        Map a packet size to the smallest histogram bin that contains it
        """
        for bin_upper in SizeHistogram.BINS:
            if size <= bin_upper:
                return bin_upper
        return SizeHistogram.BINS[-1]

    def _check_bandwidth_sample(self, timestamp: float) -> None:
        """
        Check if bandwidth sample interval has elapsed and record if so
        """
        if timestamp - self._last_sample_time >= self._bandwidth_interval:
            elapsed = timestamp - self._last_sample_time
            if elapsed > 0:
                bps = self._interval_bytes / elapsed
                pps = self._interval_packets / elapsed
                sample = BandwidthSample(
                    timestamp=timestamp,
                    bytes_per_second=bps,
                    packets_per_second=pps,
                )
                self._bandwidth_samples.append(sample)
                self._maybe_alert(sample)
            self._interval_bytes = 0
            self._interval_packets = 0
            self._last_sample_time = timestamp

    def _maybe_alert(self, sample: BandwidthSample) -> None:
        """
        Record and dispatch a bandwidth alert when the sample rate exceeds
        the configured threshold
        """
        if self._alert_threshold_bps is None:
            return
        if sample.bytes_per_second <= self._alert_threshold_bps:
            return
        self._bandwidth_alerts.append(sample)
        if self._on_alert is not None:
            self._on_alert(sample)

    def get_statistics(self) -> CaptureStatistics:
        """
        Get current capture statistics snapshot (thread-safe)
        """
        with self._lock:
            # Prefer the observed packet-time span so duration and average
            # bandwidth are accurate for both live capture and pcap replay.
            if self._first_packet_time is not None:
                start_time = self._first_packet_time
                end_time = self._last_packet_time
            else:
                start_time = self._start_time
                end_time = time.time()

            return CaptureStatistics(
                start_time=start_time,
                end_time=end_time,
                total_packets=self._total_packets,
                total_bytes=self._total_bytes,
                ipv4_packets=self._ipv4_packets,
                ipv6_packets=self._ipv6_packets,
                protocol_distribution=dict(self._protocol_counts),
                protocol_bytes=dict(self._protocol_bytes),
                endpoints=dict(self._endpoints),
                conversations=dict(self._conversations),
                bandwidth_samples=list(self._bandwidth_samples),
                size_distribution=dict(self._size_distribution),
                bandwidth_alerts=list(self._bandwidth_alerts),
            )

    def reset(self) -> None:
        """
        Reset all statistics to initial state
        """
        with self._lock:
            self._start_time = 0.0
            self._last_sample_time = 0.0
            self._first_packet_time = None
            self._last_packet_time = 0.0
            self._interval_bytes = 0
            self._interval_packets = 0
            self._total_packets = 0
            self._total_bytes = 0
            self._ipv4_packets = 0
            self._ipv6_packets = 0
            self._protocol_counts = defaultdict(int)
            self._protocol_bytes = defaultdict(int)
            self._endpoints = {}
            self._conversations = {}
            self._bandwidth_samples = []
            self._size_distribution = defaultdict(int)
            self._bandwidth_alerts = []

    @property
    def packet_count(self) -> int:
        """
        Get current packet count (thread-safe)
        """
        with self._lock:
            return self._total_packets

    @property
    def byte_count(self) -> int:
        """
        Get current byte count (thread-safe)
        """
        with self._lock:
            return self._total_bytes


__all__ = [
    "StatisticsCollector",
]
