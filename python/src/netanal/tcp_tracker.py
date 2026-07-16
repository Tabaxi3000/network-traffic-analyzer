"""
tcp_tracker.py

TCP connection state tracking and port-scan detection

Reconstructs TCP connection lifecycles from the flags on individual
packets. Each bidirectional connection is keyed by its endpoint pair so
that traffic in both directions updates a single record. The tracker
follows the handshake (SYN -> SYN/ACK -> ACK) and teardown (FIN/RST) so
it can surface incomplete handshakes - the signature of SYN floods and
half-open port scans - alongside established and long-lived connections.

Key exports:
  TCPState - String constants for the connection states we distinguish
  TCPConnection - Per-connection record with state, timing, and counters
  PortScanAlert - A source IP that hit many ports without completing handshakes
  TCPTracker - Consumes PacketInfo, tracks connections, and reports findings

Connects to:
  models.py - consumes PacketInfo (uses tcp_flags, addresses, ports, size)
  constants.py - imports TCPFlags for flag bit tests
  statistics.py - optionally driven from record_packet() when TCP tracking is enabled
  main.py - reported by the tcp command and the capture summary
"""

from __future__ import annotations

from dataclasses import dataclass, field

from netanal.constants import TCPFlags
from netanal.models import PacketInfo

# A single source hitting at least this many distinct ports inside the
# window, without completing handshakes, is treated as a scan.
DEFAULT_SCAN_MIN_PORTS = 15
DEFAULT_SCAN_WINDOW_SECONDS = 10.0

ConnectionKey = tuple[tuple[str, int], tuple[str, int]]


class TCPState:
    """
    Connection states tracked by the state machine
    """
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT = "FIN_WAIT"
    CLOSED = "CLOSED"
    RESET = "RESET"


@dataclass(slots=True)
class TCPConnection:
    """
    State and counters for a single bidirectional TCP connection
    """
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    state: str
    start_time: float
    last_seen: float
    packets: int = 0
    bytes_total: int = 0
    syn_seen: bool = False
    synack_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False

    @property
    def duration(self) -> float:
        """
        Wall-clock lifetime of the connection in seconds
        """
        return max(0.0, self.last_seen - self.start_time)

    @property
    def is_complete_handshake(self) -> bool:
        """
        Whether the SYN was answered by a SYN/ACK
        """
        return self.syn_seen and self.synack_seen


@dataclass(slots=True)
class PortScanAlert:
    """
    Evidence that one source probed many ports without completing handshakes
    """
    source_ip: str
    target_ip: str
    port_count: int
    ports: list[int]
    first_seen: float
    last_seen: float

    @property
    def duration(self) -> float:
        """
        Time span of the observed probes in seconds
        """
        return max(0.0, self.last_seen - self.first_seen)


def _has(flags: int, bit: int) -> bool:
    """
    Test whether a TCP flag bit is set in the flag bitmask
    """
    return (flags & bit) != 0


def _connection_key(packet: PacketInfo) -> ConnectionKey:
    """
    Build the direction-independent key identifying a connection
    """
    a = (packet.src_ip, packet.src_port or 0)
    b = (packet.dst_ip, packet.dst_port or 0)
    return (a, b) if a <= b else (b, a)


class TCPTracker:
    """
    Tracks TCP connection state and detects port-scan behaviour
    """

    def __init__(self) -> None:
        """
        Initialize an empty connection table and scan-tracking state
        """
        self._connections: dict[ConnectionKey, TCPConnection] = {}
        # source ip -> {(dst_ip, dst_port): [first_seen, last_seen]}
        self._syn_probes: dict[str, dict[tuple[str, int], list[float]]] = {}
        # endpoints (ip, port) that answered a SYN with a SYN/ACK
        self._synack_targets: set[tuple[str, int]] = set()

    def process_packet(self, packet: PacketInfo) -> None:
        """
        Update connection state from a single TCP packet

        Non-TCP packets (no tcp_flags) and packets missing ports are ignored.
        """
        if packet.tcp_flags is None:
            return
        if packet.src_port is None or packet.dst_port is None:
            return

        flags = packet.tcp_flags
        key = _connection_key(packet)
        conn = self._connections.get(key)

        if conn is None:
            conn = TCPConnection(
                src_ip=packet.src_ip,
                src_port=packet.src_port,
                dst_ip=packet.dst_ip,
                dst_port=packet.dst_port,
                state=TCPState.SYN_SENT,
                start_time=packet.timestamp,
                last_seen=packet.timestamp,
            )
            self._connections[key] = conn

        conn.last_seen = packet.timestamp
        conn.packets += 1
        conn.bytes_total += packet.size

        self._apply_flags(conn, flags)
        self._track_scan(packet, flags)

    def _apply_flags(self, conn: TCPConnection, flags: int) -> None:
        """
        Advance a connection's state machine for the given flag bitmask
        """
        syn = _has(flags, TCPFlags.SYN)
        ack = _has(flags, TCPFlags.ACK)
        fin = _has(flags, TCPFlags.FIN)
        rst = _has(flags, TCPFlags.RST)

        if rst:
            conn.rst_seen = True
            conn.state = TCPState.RESET
            return

        if syn and not ack:
            conn.syn_seen = True
            conn.state = TCPState.SYN_SENT
        elif syn and ack:
            conn.synack_seen = True
            conn.state = TCPState.SYN_RECEIVED
        elif fin:
            conn.fin_seen = True
            conn.state = (
                TCPState.CLOSED if conn.state == TCPState.FIN_WAIT
                else TCPState.FIN_WAIT
            )
        elif ack and conn.state == TCPState.SYN_RECEIVED:
            conn.state = TCPState.ESTABLISHED

    def _track_scan(self, packet: PacketInfo, flags: int) -> None:
        """
        Record SYN-only probes per source and SYN/ACK responders

        A SYN with no ACK is a connection attempt; a SYN with ACK is a
        server answering, which marks that endpoint as one that completed
        a handshake (so its probes are not counted as half-open).
        """
        syn = _has(flags, TCPFlags.SYN)
        ack = _has(flags, TCPFlags.ACK)

        if syn and ack:
            self._synack_targets.add((packet.src_ip, packet.src_port or 0))
            return

        if not syn:
            return

        target = (packet.dst_ip, packet.dst_port or 0)
        probes = self._syn_probes.setdefault(packet.src_ip, {})
        window = probes.get(target)
        if window is None:
            probes[target] = [packet.timestamp, packet.timestamp]
        else:
            window[1] = packet.timestamp

    def connections(self) -> list[TCPConnection]:
        """
        Return all tracked connections
        """
        return list(self._connections.values())

    def incomplete_handshakes(self) -> list[TCPConnection]:
        """
        Return connections where a SYN was never answered by a SYN/ACK
        """
        return [
            c for c in self._connections.values()
            if c.syn_seen and not c.synack_seen and not c.rst_seen
        ]

    def established_connections(self) -> list[TCPConnection]:
        """
        Return connections that reached the ESTABLISHED state
        """
        return [
            c for c in self._connections.values()
            if c.state == TCPState.ESTABLISHED
        ]

    def longest_lived(self, limit: int = 10) -> list[TCPConnection]:
        """
        Return connections sorted by lifetime, longest first
        """
        return sorted(
            self._connections.values(),
            key=lambda c: c.duration,
            reverse=True,
        )[:limit]

    def state_counts(self) -> dict[str, int]:
        """
        Count connections grouped by their current state
        """
        counts: dict[str, int] = {}
        for conn in self._connections.values():
            counts[conn.state] = counts.get(conn.state, 0) + 1
        return counts

    def detect_port_scans(
        self,
        min_ports: int = DEFAULT_SCAN_MIN_PORTS,
        window_seconds: float = DEFAULT_SCAN_WINDOW_SECONDS,
    ) -> list[PortScanAlert]:
        """
        Flag sources that probed many ports without completing handshakes

        A source is reported when it sent SYN-only packets to at least
        ``min_ports`` distinct (target, port) pairs whose probes span no
        more than ``window_seconds``.
        """
        alerts: list[PortScanAlert] = []

        for source_ip, targets in self._syn_probes.items():
            # keep only probes whose target never answered with a SYN/ACK
            open_probes = {
                target: window
                for target, window in targets.items()
                if target not in self._synack_targets
            }
            if len(open_probes) < min_ports:
                continue

            first_seen = min(w[0] for w in open_probes.values())
            last_seen = max(w[1] for w in open_probes.values())
            if last_seen - first_seen > window_seconds:
                continue

            target_ips = [t[0] for t in open_probes]
            most_common_target = max(
                set(target_ips), key=target_ips.count
            )
            ports = sorted({t[1] for t in open_probes})

            alerts.append(
                PortScanAlert(
                    source_ip=source_ip,
                    target_ip=most_common_target,
                    port_count=len(ports),
                    ports=ports,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            )

        return sorted(alerts, key=lambda a: a.port_count, reverse=True)


__all__ = [
    "DEFAULT_SCAN_MIN_PORTS",
    "DEFAULT_SCAN_WINDOW_SECONDS",
    "PortScanAlert",
    "TCPConnection",
    "TCPState",
    "TCPTracker",
]
