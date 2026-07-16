"""
dns_tracker.py

DNS query/response correlation and suspicious-domain heuristics

Matches DNS responses back to the queries that triggered them using the
transaction id and queried name, so latency, failure rate, and the most
frequently requested domains can be reported. DNS is one of the earliest
indicators of compromise: beaconing malware and DNS-tunneling exfiltration
show up as unusual query volume, long high-entropy subdomains, and bursts
of failed lookups, all of which this tracker surfaces.

Key exports:
  DNSExchange - A query optionally paired with its response and latency
  DNSTracker - Consumes PacketInfo, correlates queries/responses, and reports stats
  shannon_entropy() - Per-character Shannon entropy of a string (DGA heuristic)

Connects to:
  models.py - consumes PacketInfo (uses dns_id, dns_qr, dns_qname, dns_rcode)
  constants.py - imports DNSResponseCodes for rcode naming
  statistics.py - optionally driven from record_packet() when DNS tracking is enabled
  main.py - reported by the dns command
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

from netanal.constants import DNSResponseCodes
from netanal.models import PacketInfo

# Defaults for the DGA / tunneling heuristic.
DEFAULT_SUSPICIOUS_MIN_LENGTH = 30
DEFAULT_SUSPICIOUS_MIN_ENTROPY = 3.5


@dataclass(slots=True)
class DNSExchange:
    """
    A DNS query and, once correlated, its response and round-trip latency
    """
    transaction_id: int
    domain: str
    query_time: float
    response_time: float | None = None
    rcode: int | None = None
    answered: bool = False

    @property
    def latency(self) -> float | None:
        """
        Round-trip latency in seconds, or None if unanswered
        """
        if self.response_time is None:
            return None
        return max(0.0, self.response_time - self.query_time)

    @property
    def rcode_name(self) -> str | None:
        """
        Human-readable name of the DNS response code
        """
        if self.rcode is None:
            return None
        return DNSResponseCodes.NAMES.get(self.rcode, f"RCODE{self.rcode}")

    @property
    def is_failure(self) -> bool:
        """
        Whether the response indicated an error (non-zero rcode)
        """
        return self.answered and self.rcode is not None and self.rcode != DNSResponseCodes.NOERROR


def shannon_entropy(text: str) -> float:
    """
    Per-character Shannon entropy (bits) of a string

    High entropy in a domain label is a hallmark of algorithmically
    generated domains and encoded tunneling payloads.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


class DNSTracker:
    """
    Correlates DNS queries with responses and tracks query patterns
    """

    def __init__(self) -> None:
        """
        Initialize empty pending-query and exchange state
        """
        # (transaction_id, domain) -> index into self._exchanges
        self._pending: dict[tuple[int, str], int] = {}
        self._exchanges: list[DNSExchange] = []
        self._domain_counts: Counter[str] = Counter()

    def process_packet(self, packet: PacketInfo) -> None:
        """
        Feed a packet's DNS fields into the correlator

        Packets without a DNS transaction id are ignored.
        """
        if packet.dns_id is None or packet.dns_qr is None:
            return

        if packet.dns_qr == 0:
            self._record_query(packet)
        else:
            self._record_response(packet)

    def _record_query(self, packet: PacketInfo) -> None:
        """
        Store a pending query keyed by transaction id and domain
        """
        domain = packet.dns_qname or ""
        if domain:
            self._domain_counts[domain] += 1

        exchange = DNSExchange(
            transaction_id=packet.dns_id or 0,
            domain=domain,
            query_time=packet.timestamp,
        )
        self._exchanges.append(exchange)
        self._pending[(packet.dns_id or 0, domain)] = len(self._exchanges) - 1

    def _record_response(self, packet: PacketInfo) -> None:
        """
        Correlate a response with its pending query, if one exists
        """
        domain = packet.dns_qname or ""
        key = (packet.dns_id or 0, domain)
        index = self._pending.pop(key, None)

        if index is None:
            # Response with no matching query still counts as an exchange
            exchange = DNSExchange(
                transaction_id=packet.dns_id or 0,
                domain=domain,
                query_time=packet.timestamp,
                response_time=packet.timestamp,
                rcode=packet.dns_rcode,
                answered=True,
            )
            self._exchanges.append(exchange)
            return

        exchange = self._exchanges[index]
        exchange.response_time = packet.timestamp
        exchange.rcode = packet.dns_rcode
        exchange.answered = True

    def exchanges(self) -> list[DNSExchange]:
        """
        Return all recorded query/response exchanges
        """
        return list(self._exchanges)

    def pending_queries(self) -> list[DNSExchange]:
        """
        Return queries that never received a response
        """
        return [e for e in self._exchanges if not e.answered]

    def failures(self) -> list[DNSExchange]:
        """
        Return exchanges whose response indicated an error
        """
        return [e for e in self._exchanges if e.is_failure]

    def average_latency(self) -> float | None:
        """
        Mean round-trip latency across answered queries, or None if none
        """
        latencies = [
            e.latency for e in self._exchanges if e.latency is not None
        ]
        if not latencies:
            return None
        return sum(latencies) / len(latencies)

    def failure_rate(self) -> float:
        """
        Fraction of answered queries that returned an error rcode
        """
        answered = [e for e in self._exchanges if e.answered]
        if not answered:
            return 0.0
        return len(self.failures()) / len(answered)

    def most_queried(self, limit: int = 10) -> list[tuple[str, int]]:
        """
        Return the most frequently queried domains and their counts
        """
        return self._domain_counts.most_common(limit)

    def unique_domains(self) -> int:
        """
        Number of distinct domains queried
        """
        return len(self._domain_counts)

    def suspicious_domains(
        self,
        min_length: int = DEFAULT_SUSPICIOUS_MIN_LENGTH,
        min_entropy: float = DEFAULT_SUSPICIOUS_MIN_ENTROPY,
    ) -> list[tuple[str, float]]:
        """
        Return domains that look algorithmically generated or tunneled

        A domain is flagged when it is unusually long and its longest label
        has high per-character entropy. Returns (domain, entropy) pairs
        sorted by entropy, highest first.
        """
        flagged: list[tuple[str, float]] = []
        for domain in self._domain_counts:
            if len(domain) < min_length:
                continue
            longest_label = max(domain.split("."), key=len, default="")
            entropy = shannon_entropy(longest_label)
            if entropy >= min_entropy:
                flagged.append((domain, entropy))
        return sorted(flagged, key=lambda item: item[1], reverse=True)


__all__ = [
    "DEFAULT_SUSPICIOUS_MIN_ENTROPY",
    "DEFAULT_SUSPICIOUS_MIN_LENGTH",
    "DNSExchange",
    "DNSTracker",
    "shannon_entropy",
]
