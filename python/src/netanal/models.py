"""
models.py

Data models for packet capture and network traffic analysis

Defines all shared data structures used across the project. PacketInfo
is frozen and slotted for efficiency since thousands are created per
session. CaptureStatistics holds the aggregated view of an entire session
including protocol distribution, per-endpoint counters, and bandwidth samples.

Key exports:
  Protocol - StrEnum of network protocols (TCP, UDP, ICMP, DNS, HTTP, HTTPS, ARP, IPV6, OTHER)
  PacketInfo - Frozen dataclass for a single parsed packet (carries IP version, TCP flags, DNS fields)
  EndpointStats - Per-IP counters with total_packets and total_bytes computed properties
  ConversationStats - Bidirectional traffic stats between two IPs
  BandwidthSample - Point-in-time bandwidth measurement
  CaptureStatistics - Full session aggregate with top talkers, protocol percentages, IPv4/IPv6 split, and size distribution
  CaptureConfig - Frozen config for a capture session (interface, filter, count, timeout, alert threshold)
  ExportOptions - Flags controlling what to include in export output

Connects to:
  analyzer.py - creates PacketInfo instances
  statistics.py - accumulates data into EndpointStats, ConversationStats, CaptureStatistics
  filters.py - imports Protocol for BPF mapping
  capture.py - imports CaptureConfig, CaptureStatistics, PacketInfo
  output.py - imports CaptureStatistics, PacketInfo, Protocol
  export.py - imports CaptureStatistics, ExportOptions, PacketInfo, Protocol
  visualization.py - imports CaptureStatistics, Protocol
  __init__.py - re-exports all models to the public API
"""

from dataclasses import dataclass, field
from enum import StrEnum


class Protocol(StrEnum):
    """
    Network protocols identified during packet analysis
    """
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    DNS = "DNS"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    ARP = "ARP"
    IPV6 = "IPv6"
    OTHER = "OTHER"


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """
    Information extracted from a single captured packet

    Beyond the addressing and protocol basics, PacketInfo also carries the
    network-layer IP version, the raw TCP flag bitmask (used by connection
    tracking and port-scan detection), and DNS transaction fields (used by
    query/response correlation). All of these are optional and default to
    None for packets where they do not apply.
    """
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: Protocol
    size: int
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    ip_version: int | None = None
    tcp_flags: int | None = None
    dns_id: int | None = None
    dns_qr: int | None = None
    dns_qname: str | None = None
    dns_rcode: int | None = None


@dataclass(slots=True)
class EndpointStats:
    """
    Traffic statistics for a single network endpoint
    """
    ip_address: str
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0

    @property
    def total_packets(self) -> int:
        """
        Calculate total packets for this endpoint
        """
        return self.packets_sent + self.packets_received

    @property
    def total_bytes(self) -> int:
        """
        Calculate total bytes for this endpoint
        """
        return self.bytes_sent + self.bytes_received


@dataclass(slots=True)
class ConversationStats:
    """
    Traffic statistics for a conversation between two endpoints
    """
    endpoint_a: str
    endpoint_b: str
    packets: int = 0
    bytes_total: int = 0


@dataclass(slots=True)
class BandwidthSample:
    """
    Bandwidth measurement at a point in time
    """
    timestamp: float
    bytes_per_second: float
    packets_per_second: float


@dataclass(slots=True)
class CaptureStatistics:
    """
    Aggregated statistics from a packet capture session
    """
    start_time: float = 0.0
    end_time: float = 0.0
    total_packets: int = 0
    total_bytes: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    protocol_distribution: dict[Protocol,
                                int] = field(default_factory=dict)
    protocol_bytes: dict[Protocol, int] = field(default_factory=dict)
    endpoints: dict[str, EndpointStats] = field(default_factory=dict)
    conversations: dict[tuple[str,
                              str],
                        ConversationStats] = field(default_factory=dict)
    bandwidth_samples: list[BandwidthSample] = field(
        default_factory=list
    )
    size_distribution: dict[int, int] = field(default_factory=dict)
    bandwidth_alerts: list[BandwidthSample] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        """
        Calculate capture duration in seconds
        """
        if self.end_time <= self.start_time:
            return 0.0
        return self.end_time - self.start_time

    @property
    def average_bandwidth(self) -> float:
        """
        Calculate average bandwidth in bytes per second
        """
        duration = self.duration_seconds
        if duration <= 0:
            return 0.0
        return self.total_bytes / duration

    def get_top_talkers(self, limit: int = 10) -> list[EndpointStats]:
        """
        Return endpoints sorted by total bytes transferred
        """
        sorted_endpoints = sorted(
            self.endpoints.values(),
            key=lambda e: e.total_bytes,
            reverse=True
        )
        return sorted_endpoints[: limit]

    def get_protocol_percentages(self) -> dict[Protocol, float]:
        """
        Calculate protocol distribution as percentages
        """
        if self.total_packets == 0:
            return {}
        return {
            proto: (count / self.total_packets) * 100
            for proto, count in self.protocol_distribution.items()
        }

    def get_ip_version_percentages(self) -> dict[str, float]:
        """
        Calculate the IPv4 vs IPv6 share of classified IP traffic
        """
        total = self.ipv4_packets + self.ipv6_packets
        if total == 0:
            return {}
        return {
            "IPv4": (self.ipv4_packets / total) * 100,
            "IPv6": (self.ipv6_packets / total) * 100,
        }


@dataclass(frozen=True, slots=True)
class CaptureConfig:
    """
    Configuration for a packet capture session
    """
    interface: str | None = None
    bpf_filter: str | None = None
    packet_count: int | None = None
    timeout_seconds: float | None = None
    promiscuous: bool = True
    store_packets: bool = False
    alert_threshold_bps: float | None = None


@dataclass(frozen=True, slots=True)
class ExportOptions:
    """
    Options for exporting capture data
    """
    include_packets: bool = True
    include_statistics: bool = True
    include_endpoints: bool = True
    include_conversations: bool = True
    pretty_print: bool = True
