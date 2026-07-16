"""
test_dns_tracker.py

Tests for DNS query/response correlation and heuristics

Covers query/response matching by transaction id and domain, latency and
failure-rate computation, unanswered query tracking, Shannon entropy, and
suspicious-domain flagging.

Connects to:
  dns_tracker.py - DNSTracker and shannon_entropy under test
  models.py - builds PacketInfo inputs
"""

import pytest

from netanal.dns_tracker import DNSTracker, shannon_entropy
from netanal.models import PacketInfo, Protocol


def _dns(dns_id, qr, qname, ts=0.0, rcode=None):
    """
    Build a minimal DNS PacketInfo
    """
    return PacketInfo(
        timestamp=ts,
        src_ip="10.0.0.5",
        dst_ip="8.8.8.8",
        protocol=Protocol.DNS,
        size=80,
        src_port=40000,
        dst_port=53,
        dns_id=dns_id,
        dns_qr=qr,
        dns_qname=qname,
        dns_rcode=rcode,
    )


class TestCorrelation:
    """
    Tests for query/response correlation
    """
    def test_query_response_matched(self):
        tracker = DNSTracker()
        tracker.process_packet(_dns(0x1234, 0, "example.com", ts=1.0))
        tracker.process_packet(_dns(0x1234, 1, "example.com", ts=1.05, rcode=0))

        exchanges = tracker.exchanges()
        assert len(exchanges) == 1
        assert exchanges[0].answered
        assert exchanges[0].latency == pytest.approx(0.05)
        assert exchanges[0].rcode_name == "NOERROR"

    def test_average_latency(self):
        tracker = DNSTracker()
        tracker.process_packet(_dns(1, 0, "a.com", ts=0.0))
        tracker.process_packet(_dns(1, 1, "a.com", ts=0.10, rcode=0))
        tracker.process_packet(_dns(2, 0, "b.com", ts=0.0))
        tracker.process_packet(_dns(2, 1, "b.com", ts=0.30, rcode=0))
        assert tracker.average_latency() == 0.20

    def test_unanswered_query_tracked(self):
        tracker = DNSTracker()
        tracker.process_packet(_dns(9, 0, "lonely.com", ts=0.0))
        pending = tracker.pending_queries()
        assert len(pending) == 1
        assert pending[0].domain == "lonely.com"
        assert tracker.average_latency() is None


class TestFailures:
    """
    Tests for failure detection
    """
    def test_nxdomain_counted_as_failure(self):
        tracker = DNSTracker()
        tracker.process_packet(_dns(1, 0, "ok.com", ts=0.0))
        tracker.process_packet(_dns(1, 1, "ok.com", ts=0.1, rcode=0))
        tracker.process_packet(_dns(2, 0, "bad.invalid", ts=0.0))
        tracker.process_packet(_dns(2, 1, "bad.invalid", ts=0.1, rcode=3))

        failures = tracker.failures()
        assert len(failures) == 1
        assert failures[0].rcode_name == "NXDOMAIN"
        assert tracker.failure_rate() == 0.5


class TestDomainCounts:
    """
    Tests for domain frequency and uniqueness
    """
    def test_most_queried(self):
        tracker = DNSTracker()
        for _ in range(3):
            tracker.process_packet(_dns(1, 0, "popular.com"))
        tracker.process_packet(_dns(2, 0, "rare.com"))
        assert tracker.most_queried(1) == [("popular.com", 3)]
        assert tracker.unique_domains() == 2


class TestEntropy:
    """
    Tests for the DGA / tunneling heuristic
    """
    def test_shannon_entropy_uniform_higher_than_repeated(self):
        assert shannon_entropy("aaaaaa") == 0.0
        assert shannon_entropy("abcdef") > 2.0

    def test_suspicious_domain_flagged(self):
        tracker = DNSTracker()
        tunneled = "x7f3k9q2p1z8w4b6m0v5c3n7d2h8j4l1.exfil.example.com"
        tracker.process_packet(_dns(1, 0, tunneled))
        tracker.process_packet(_dns(2, 0, "normal.com"))
        flagged = tracker.suspicious_domains(min_length=30, min_entropy=3.0)
        assert any(domain == tunneled for domain, _ in flagged)
        assert all(domain != "normal.com" for domain, _ in flagged)
