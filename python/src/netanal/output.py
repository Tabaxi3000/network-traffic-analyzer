"""
output.py

Rich console output formatting for network traffic analysis

Handles all terminal display for capture sessions and analysis results.
The console instance is created once with environment-aware settings for
CI, NO_COLOR, and non-TTY environments. Display functions cover streaming
packet output, session summary panels, protocol tables, top talkers, and
bandwidth statistics.

Key exports:
  console - Shared Rich Console instance created by get_console()
  create_capture_progress() - Returns a Rich Progress bar for live capture display
  print_packet() - Streams a single packet line with protocol color coding and optional vendor
  print_protocol_table() - Renders protocol distribution as a Rich table
  print_top_talkers() - Renders the busiest endpoints ranked by bytes
  print_capture_summary() - Renders session totals (including IPv4/IPv6 split) in a bordered panel
  print_bandwidth_stats() - Renders min/max/avg bandwidth as a table
  print_bandwidth_alert() - Renders a prominent alert when bandwidth crosses a threshold
  print_size_distribution() - Renders the packet size histogram as a table
  print_tcp_report() - Renders TCP connection states and long-lived connections
  print_port_scans() - Renders detected port-scan sources
  print_dns_report() - Renders DNS latency, failures, top domains, and suspicious lookups
  print_anomalies() - Renders detected traffic anomalies
  format_bytes() - Converts raw byte counts to human-readable strings
  format_duration() - Converts seconds to an hours/minutes/seconds string

Connects to:
  models.py - imports CaptureStatistics, PacketInfo, Protocol
  constants.py - imports ByteUnits, ProtocolColors, TimeConstants
  mac_lookup.py - resolves the source MAC vendor for streamed packets
  main.py - imports console and all print_* functions
"""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from netanal.constants import ByteUnits, ProtocolColors, TimeConstants
from netanal.mac_lookup import UNKNOWN_VENDOR, lookup_manufacturer
from netanal.models import BandwidthSample, CaptureStatistics, PacketInfo, Protocol

if TYPE_CHECKING:
    from netanal.anomaly import Anomaly
    from netanal.dns_tracker import DNSTracker
    from netanal.tcp_tracker import PortScanAlert, TCPTracker


def get_console() -> Console:
    """
    Create console with environment-aware settings
    """
    if not sys.stdout.isatty():
        return Console(force_terminal=False, no_color=True)
    if os.environ.get("CI"):
        return Console(force_terminal=True, force_interactive=False)
    if os.environ.get("NO_COLOR"):
        return Console(no_color=True)
    return Console()


console = get_console()


def create_capture_progress() -> Progress:
    """
    Create progress display for packet capture
    """
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )


def _get_protocol_color(protocol: Protocol) -> str:
    """
    Get Rich console color for a protocol
    """
    return ProtocolColors.RICH.get(protocol.value, "white")


def print_packet(packet: PacketInfo, show_vendor: bool = False) -> None:
    """
    Print single packet information

    When show_vendor is set and the source MAC resolves to a known
    manufacturer, the vendor name is appended to the line.
    """
    color = _get_protocol_color(packet.protocol)
    port_info = ""

    if packet.src_port and packet.dst_port:
        port_info = f":{packet.src_port} -> :{packet.dst_port}"

    vendor_info = ""
    if show_vendor and packet.src_mac:
        vendor = lookup_manufacturer(packet.src_mac)
        if vendor != UNKNOWN_VENDOR:
            vendor_info = f" [dim]({vendor})[/dim]"

    console.print(
        f"[{color}]{packet.protocol.value:5}[/{color}] "
        f"{packet.src_ip:15} -> {packet.dst_ip:15} "
        f"{port_info:20} "
        f"[dim]{packet.size:6} bytes[/dim]"
        f"{vendor_info}"
    )


def print_protocol_table(stats: CaptureStatistics) -> None:
    """
    Print protocol distribution table
    """
    table = Table(title="Protocol Distribution")
    table.add_column("Protocol", style="cyan", justify="left")
    table.add_column("Packets", style="green", justify="right")
    table.add_column("Bytes", style="yellow", justify="right")
    table.add_column("Percentage", style="magenta", justify="right")

    percentages = stats.get_protocol_percentages()

    for protocol in sorted(stats.protocol_distribution.keys(),
                           key=lambda p: p.value):
        count = stats.protocol_distribution[protocol]
        bytes_count = stats.protocol_bytes.get(protocol, 0)
        pct = percentages.get(protocol, 0.0)
        table.add_row(
            protocol.value,
            f"{count:,}",
            format_bytes(bytes_count),
            f"{pct:.1f}%",
        )

    console.print(table)


def print_top_talkers(stats: CaptureStatistics, limit: int = 10) -> None:
    """
    Print top talkers table
    """
    table = Table(title=f"Top {limit} Talkers")
    table.add_column("IP Address", style="cyan", justify="left")
    table.add_column("Packets Sent", style="green", justify="right")
    table.add_column("Packets Recv", style="yellow", justify="right")
    table.add_column("Bytes Sent", style="blue", justify="right")
    table.add_column("Bytes Recv", style="magenta", justify="right")
    table.add_column("Total", style="white", justify="right")

    top_talkers = stats.get_top_talkers(limit)

    for endpoint in top_talkers:
        table.add_row(
            endpoint.ip_address,
            f"{endpoint.packets_sent:,}",
            f"{endpoint.packets_received:,}",
            format_bytes(endpoint.bytes_sent),
            format_bytes(endpoint.bytes_received),
            format_bytes(endpoint.total_bytes),
        )

    console.print(table)


def print_capture_summary(stats: CaptureStatistics) -> None:
    """
    Print capture session summary panel
    """
    duration = stats.duration_seconds
    avg_bandwidth = stats.average_bandwidth

    summary_lines = [
        f"Duration: {format_duration(duration)}",
        f"Total Packets: {stats.total_packets:,}",
        f"Total Bytes: {format_bytes(stats.total_bytes)}",
        f"Average Bandwidth: {format_bytes(avg_bandwidth)}/s",
        f"Unique Endpoints: {len(stats.endpoints)}",
        f"Protocols Seen: {len(stats.protocol_distribution)}",
    ]

    if stats.ipv4_packets or stats.ipv6_packets:
        version_pct = stats.get_ip_version_percentages()
        summary_lines.append(
            f"IP Version: IPv4 {stats.ipv4_packets:,} "
            f"({version_pct.get('IPv4', 0.0):.1f}%) / "
            f"IPv6 {stats.ipv6_packets:,} "
            f"({version_pct.get('IPv6', 0.0):.1f}%)"
        )

    panel = Panel(
        "\n".join(summary_lines),
        title="[bold]Capture Summary[/bold]",
        border_style="green",
    )
    console.print(panel)


def print_bandwidth_stats(stats: CaptureStatistics) -> None:
    """
    Print bandwidth statistics
    """
    if not stats.bandwidth_samples:
        console.print("[yellow]No bandwidth samples recorded[/yellow]")
        return

    samples = stats.bandwidth_samples
    max_bps = max(s.bytes_per_second for s in samples)
    min_bps = min(s.bytes_per_second for s in samples)
    avg_bps = sum(s.bytes_per_second for s in samples) / len(samples)

    table = Table(title="Bandwidth Statistics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green", justify="right")

    table.add_row("Peak", f"{format_bytes(max_bps)}/s")
    table.add_row("Minimum", f"{format_bytes(min_bps)}/s")
    table.add_row("Average", f"{format_bytes(avg_bps)}/s")
    table.add_row("Samples", f"{len(samples)}")

    console.print(table)


def print_bandwidth_alert(
    sample: BandwidthSample,
    threshold_bps: float,
) -> None:
    """
    Print a prominent alert when bandwidth exceeds the configured threshold
    """
    panel = Panel(
        f"[bold]Bandwidth {format_bytes(sample.bytes_per_second)}/s[/bold] "
        f"exceeded threshold {format_bytes(threshold_bps)}/s "
        f"({sample.packets_per_second:.0f} packets/s)",
        title="[bold red]BANDWIDTH ALERT[/bold red]",
        border_style="red",
    )
    console.print(panel)


def print_size_distribution(stats: CaptureStatistics) -> None:
    """
    Print packet size distribution as a table with a text bar
    """
    if not stats.size_distribution:
        console.print("[yellow]No packet size data recorded[/yellow]")
        return

    table = Table(title="Packet Size Distribution")
    table.add_column("Size Bucket (<=)", style="cyan", justify="right")
    table.add_column("Packets", style="green", justify="right")
    table.add_column("Percentage", style="magenta", justify="right")
    table.add_column("", style="blue")

    total = sum(stats.size_distribution.values())
    for bucket in sorted(stats.size_distribution):
        count = stats.size_distribution[bucket]
        pct = (count / total) * 100 if total else 0.0
        bar = "█" * int(pct / 2)
        table.add_row(
            f"{bucket:,} B",
            f"{count:,}",
            f"{pct:.1f}%",
            bar,
        )

    console.print(table)


def print_tcp_report(tracker: TCPTracker, limit: int = 10) -> None:
    """
    Print TCP connection states and the longest-lived connections
    """
    state_counts = tracker.state_counts()
    if not state_counts:
        console.print("[yellow]No TCP connections tracked[/yellow]")
        return

    state_table = Table(title="TCP Connection States")
    state_table.add_column("State", style="cyan")
    state_table.add_column("Connections", style="green", justify="right")
    for state, count in sorted(state_counts.items()):
        state_table.add_row(state, f"{count:,}")
    console.print(state_table)

    incomplete = tracker.incomplete_handshakes()
    if incomplete:
        console.print(
            f"[yellow]Incomplete handshakes (SYN without SYN/ACK): "
            f"{len(incomplete):,}[/yellow]"
        )

    longest = tracker.longest_lived(limit)
    if longest:
        conn_table = Table(title=f"Longest-Lived TCP Connections (top {limit})")
        conn_table.add_column("Source", style="cyan")
        conn_table.add_column("Destination", style="yellow")
        conn_table.add_column("State", style="magenta")
        conn_table.add_column("Duration", style="green", justify="right")
        conn_table.add_column("Packets", style="blue", justify="right")
        for conn in longest:
            conn_table.add_row(
                f"{conn.src_ip}:{conn.src_port}",
                f"{conn.dst_ip}:{conn.dst_port}",
                conn.state,
                format_duration(conn.duration),
                f"{conn.packets:,}",
            )
        console.print(conn_table)


def print_port_scans(scans: list[PortScanAlert]) -> None:
    """
    Print detected port-scan sources
    """
    if not scans:
        console.print("[green]No port scans detected[/green]")
        return

    table = Table(title="[bold red]Potential Port Scans[/bold red]")
    table.add_column("Source IP", style="red")
    table.add_column("Target IP", style="yellow")
    table.add_column("Ports Probed", style="magenta", justify="right")
    table.add_column("Duration", style="green", justify="right")

    for scan in scans:
        table.add_row(
            scan.source_ip,
            scan.target_ip,
            f"{scan.port_count:,}",
            f"{scan.duration:.2f}s",
        )
    console.print(table)


def print_dns_report(tracker: DNSTracker, limit: int = 10) -> None:
    """
    Print DNS latency, failures, most-queried domains, and suspicious lookups
    """
    exchanges = tracker.exchanges()
    if not exchanges:
        console.print("[yellow]No DNS traffic observed[/yellow]")
        return

    avg_latency = tracker.average_latency()
    latency_str = (
        f"{avg_latency * 1000:.1f} ms" if avg_latency is not None else "n/a"
    )
    summary = Panel(
        f"Exchanges: {len(exchanges):,}\n"
        f"Unique Domains: {tracker.unique_domains():,}\n"
        f"Unanswered Queries: {len(tracker.pending_queries()):,}\n"
        f"Average Latency: {latency_str}\n"
        f"Failure Rate: {tracker.failure_rate() * 100:.1f}%",
        title="[bold]DNS Summary[/bold]",
        border_style="magenta",
    )
    console.print(summary)

    most_queried = tracker.most_queried(limit)
    if most_queried:
        table = Table(title=f"Most Queried Domains (top {limit})")
        table.add_column("Domain", style="cyan")
        table.add_column("Queries", style="green", justify="right")
        for domain, count in most_queried:
            table.add_row(domain or "(none)", f"{count:,}")
        console.print(table)

    failures = tracker.failures()
    if failures:
        fail_table = Table(title="Failed DNS Lookups")
        fail_table.add_column("Domain", style="cyan")
        fail_table.add_column("Response Code", style="red")
        for exchange in failures[:limit]:
            fail_table.add_row(exchange.domain or "(none)", exchange.rcode_name or "?")
        console.print(fail_table)

    suspicious = tracker.suspicious_domains()
    if suspicious:
        sus_table = Table(title="[bold red]Suspicious Domains (possible DGA/tunneling)[/bold red]")
        sus_table.add_column("Domain", style="red")
        sus_table.add_column("Entropy", style="yellow", justify="right")
        for domain, entropy in suspicious[:limit]:
            sus_table.add_row(domain, f"{entropy:.2f}")
        console.print(sus_table)


def print_anomalies(anomalies: list[Anomaly]) -> None:
    """
    Print detected traffic anomalies
    """
    if not anomalies:
        console.print("[green]No anomalies detected[/green]")
        return

    severity_colors = {"low": "yellow", "medium": "orange3", "high": "red"}
    table = Table(title="[bold]Detected Anomalies[/bold]")
    table.add_column("Metric", style="cyan")
    table.add_column("Severity", justify="center")
    table.add_column("Z-score", style="magenta", justify="right")
    table.add_column("Description", style="white")

    for anomaly in anomalies:
        color = severity_colors.get(anomaly.severity, "white")
        table.add_row(
            anomaly.metric,
            f"[{color}]{anomaly.severity.upper()}[/{color}]",
            f"{anomaly.zscore:+.1f}" if anomaly.zscore else "-",
            anomaly.description,
        )
    console.print(table)


def print_interfaces(interfaces: list[str]) -> None:
    """
    Print available network interfaces
    """
    table = Table(title="Available Interfaces")
    table.add_column("Interface", style="cyan")

    for iface in interfaces:
        table.add_row(iface)

    console.print(table)


def print_error(message: str) -> None:
    """
    Print error message
    """
    console.print(f"[red]Error:[/red] {message}")


def print_warning(message: str) -> None:
    """
    Print warning message
    """
    console.print(f"[yellow]Warning:[/yellow] {message}")


def print_success(message: str) -> None:
    """
    Print success message
    """
    console.print(f"[green]Success:[/green] {message}")


def format_bytes(num_bytes: int | float) -> str:
    """
    Format byte count with appropriate unit
    """
    for unit in ByteUnits.UNITS[:-1]:
        if abs(num_bytes) < ByteUnits.BYTES_PER_KB:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= ByteUnits.BYTES_PER_KB
    return f"{num_bytes:.1f} {ByteUnits.UNITS[-1]}"


def format_duration(seconds: float) -> str:
    """
    Format duration in human-readable form
    """
    if seconds < TimeConstants.SECONDS_PER_MINUTE:
        return f"{seconds:.1f}s"
    if seconds < TimeConstants.SECONDS_PER_HOUR:
        minutes = int(seconds // TimeConstants.SECONDS_PER_MINUTE)
        secs = seconds % TimeConstants.SECONDS_PER_MINUTE
        return f"{minutes}m {secs:.1f}s"
    hours = int(seconds // TimeConstants.SECONDS_PER_HOUR)
    minutes = int(
        (seconds % TimeConstants.SECONDS_PER_HOUR) //
        TimeConstants.SECONDS_PER_MINUTE
    )
    return f"{hours}h {minutes}m"


__all__ = [
    "console",
    "create_capture_progress",
    "format_bytes",
    "format_duration",
    "get_console",
    "print_anomalies",
    "print_bandwidth_alert",
    "print_bandwidth_stats",
    "print_capture_summary",
    "print_dns_report",
    "print_error",
    "print_interfaces",
    "print_packet",
    "print_port_scans",
    "print_protocol_table",
    "print_size_distribution",
    "print_success",
    "print_tcp_report",
    "print_top_talkers",
    "print_warning",
]
