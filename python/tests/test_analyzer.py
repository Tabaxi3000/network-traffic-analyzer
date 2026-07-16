"""
test_analyzer.py

Tests for packet analysis of the extended PacketInfo fields

Builds Scapy packets and verifies IPv4/IPv6 version tagging, ICMPv6
classification, TCP flag capture, and DNS transaction field extraction.

Connects to:
  analyzer.py - extract_packet_info and identify_protocol under test
  models.py - Protocol enum
"""

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import Ether

from netanal.analyzer import extract_packet_info, identify_protocol
from netanal.constants import TCPFlags
from netanal.models import Protocol


class TestIpVersion:
    """
    Tests for IP version tagging
    """
    def test_ipv4_tagged(self):
        pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=80)
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.ip_version == 4

    def test_ipv6_tagged_and_captured(self):
        pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2") / TCP(dport=443)
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.ip_version == 6
        assert info.src_ip == "fe80::1"
        assert info.protocol == Protocol.HTTPS

    def test_ipv6_icmp_classified_as_icmp(self):
        pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()
        assert identify_protocol(pkt) == Protocol.ICMP

    def test_pure_ipv6_classified(self):
        pkt = Ether() / IPv6(src="fe80::1", dst="fe80::2")
        assert identify_protocol(pkt) == Protocol.IPV6


class TestTcpFlags:
    """
    Tests for TCP flag capture
    """
    def test_syn_flag_captured(self):
        pkt = Ether() / IP() / TCP(flags="S")
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.tcp_flags == TCPFlags.SYN

    def test_syn_ack_flags_captured(self):
        pkt = Ether() / IP() / TCP(flags="SA")
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.tcp_flags == TCPFlags.SYN | TCPFlags.ACK


class TestDnsFields:
    """
    Tests for DNS field extraction
    """
    def test_query_fields(self):
        pkt = Ether() / IP() / UDP(sport=40000, dport=53) / DNS(
            id=0xABCD, qr=0, qd=DNSQR(qname="example.com")
        )
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.dns_id == 0xABCD
        assert info.dns_qr == 0
        assert info.dns_qname == "example.com"
        assert info.dns_rcode is None

    def test_response_rcode(self):
        pkt = Ether() / IP() / UDP(sport=53, dport=40000) / DNS(
            id=0xABCD, qr=1, rcode=3, qd=DNSQR(qname="nope.invalid")
        )
        info = extract_packet_info(pkt)
        assert info is not None
        assert info.dns_qr == 1
        assert info.dns_rcode == 3


class TestNonIpDropped:
    """
    Tests that non-IP, non-ARP packets return None
    """
    def test_bare_ethernet_returns_none(self):
        assert extract_packet_info(Ether()) is None
