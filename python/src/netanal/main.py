"""
main.py

Typer CLI commands for network traffic analyzer

Defines the netanal CLI with six commands: capture, analyze, stats, export,
chart, and interfaces. Capture performs live sniffing via CaptureEngine with
optional verbose packet streaming and JSON output. The analyze, stats, export,
and chart commands load from a pcap file through _analyze_pcap_to_stats,
which replays packets through StatisticsCollector.

Key exports:
  app - The Typer application instance, used as the entry point in __main__.py

Connects to:
  analyzer.py - calls analyze_pcap_file() for all pcap-based commands
  capture.py - imports CaptureConfig, CaptureEngine, GracefulCapture, check_capture_permissions, get_available_interfaces
  export.py - calls export_to_json(), export_to_csv(), statistics_to_dict()
  filters.py - calls validate_bpf_filter() before starting a live capture
  output.py - imports console and all print_* functions
  statistics.py - creates StatisticsCollector to process replayed pcap packets
  visualization.py - calls chart creation functions for the chart command
  __init__.py - imports __version__ for the --version flag
"""

import json
from pathlib import Path
from typing import Annotated, Literal

import typer

from netanal import __version__
from netanal.analyzer import analyze_pcap_file
from netanal.anomaly import AnomalyDetector
from netanal.capture import (
    CaptureConfig,
    CaptureEngine,
    GracefulCapture,
    check_capture_permissions,
    get_available_interfaces,
)
from netanal.constants import ByteUnits
from netanal.crypto import PcapCryptoError, decrypt_pcap, encrypt_pcap
from netanal.dns_tracker import DNSTracker
from netanal.export import (
    export_to_csv,
    export_to_json,
    statistics_to_dict,
)
from netanal.filters import validate_bpf_filter
from netanal.mac_lookup import load_oui_file, register_oui_database
from netanal.models import BandwidthSample, CaptureStatistics, PacketInfo
from netanal.output import (
    console,
    print_anomalies,
    print_bandwidth_alert,
    print_bandwidth_stats,
    print_capture_summary,
    print_dns_report,
    print_error,
    print_interfaces,
    print_packet,
    print_port_scans,
    print_protocol_table,
    print_size_distribution,
    print_success,
    print_tcp_report,
    print_top_talkers,
    print_warning,
)
from netanal.statistics import StatisticsCollector
from netanal.tcp_tracker import TCPTracker
from netanal.visualization import (
    create_bandwidth_chart,
    create_protocol_bar_chart,
    create_size_histogram,
    create_top_talkers_chart,
    generate_all_charts,
    save_chart,
)


ExportFormat = Literal["json", "csv"]
ChartType = Literal[
    "protocols", "top-talkers", "bandwidth", "size-histogram", "all"
]


def _load_oui_database(oui_file: Path | None) -> None:
    """
    Load a user-supplied OUI database file into the MAC vendor lookup
    """
    if oui_file is None:
        return
    if not oui_file.exists():
        print_warning(f"OUI file not found, using built-in table: {oui_file}")
        return
    entries = load_oui_file(oui_file)
    register_oui_database(entries)
    print_success(f"Loaded {len(entries):,} OUI entries from {oui_file}")


def _build_trackers(
    packets: list[PacketInfo],
) -> tuple[TCPTracker, DNSTracker]:
    """
    Replay parsed packets through the TCP and DNS trackers
    """
    tcp_tracker = TCPTracker()
    dns_tracker = DNSTracker()
    for packet in packets:
        tcp_tracker.process_packet(packet)
        dns_tracker.process_packet(packet)
    return tcp_tracker, dns_tracker

app = typer.Typer(
    name="netanal",
    help="[bold cyan]Network Traffic Analyzer[/bold cyan] - Capture and analyze packets",
    rich_markup_mode="rich",
    no_args_is_help=True,
)


def _analyze_pcap_to_stats(pcap_file: Path) -> tuple[CaptureStatistics,
                                                     list[PacketInfo]]:
    """
    Analyze a PCAP file and return statistics with packet list
    """
    packets = analyze_pcap_file(str(pcap_file))
    collector = StatisticsCollector()
    collector.start()

    for packet in packets:
        collector.record_packet(packet)

    return collector.get_statistics(), packets


def version_callback(value: bool) -> None:
    """
    Display version and exit
    """
    if value:
        console.print(
            f"[bold cyan]netanal[/bold cyan] version [green]{__version__}[/green]"
        )
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-v",
            help="Show version and exit",
            callback=version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """
    [bold cyan]Network Traffic Analyzer[/bold cyan]

    Capture and analyze network packets with protocol distribution,
    top talkers identification, and bandwidth visualization.
    """


@app.command()
def capture(
    interface: Annotated[
        str | None,
        typer.Option(
            "--interface",
            "-i",
            help="Network interface to capture on",
        ),
    ] = None,
    filter_expr: Annotated[
        str | None,
        typer.Option(
            "--filter",
            "-f",
            help="BPF filter expression",
        ),
    ] = None,
    count: Annotated[
        int | None,
        typer.Option(
            "--count",
            "-c",
            help="Number of packets to capture",
        ),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option(
            "--timeout",
            "-t",
            help="Capture timeout in seconds",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Output file for results (JSON)",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            help="Show individual packets",
        ),
    ] = False,
    alert_threshold: Annotated[
        float | None,
        typer.Option(
            "--alert-threshold",
            help="Alert when bandwidth exceeds this many MB/s",
        ),
    ] = None,
    oui_file: Annotated[
        Path | None,
        typer.Option(
            "--oui-file",
            help="OUI database file (IEEE oui.txt or CSV) for MAC vendor lookup",
        ),
    ] = None,
    show_vendor: Annotated[
        bool,
        typer.Option(
            "--show-vendor",
            help="Show MAC address manufacturer with each packet (implies --verbose)",
        ),
    ] = False,
) -> None:
    """
    [bold green]Capture[/bold green] live network packets

    Examples:
        netanal capture -i eth0 --count 100
        netanal capture --filter "tcp port 80" --timeout 30
        netanal capture -i lo -c 50 --verbose
        netanal capture -i eth0 --alert-threshold 1.0
        netanal capture -i eth0 --show-vendor
    """
    can_capture, msg = check_capture_permissions()
    if not can_capture:
        print_error(f"Cannot capture packets: {msg}")
        raise typer.Exit(1)

    if filter_expr and not validate_bpf_filter(filter_expr):
        print_error(f"Invalid BPF filter: {filter_expr}")
        raise typer.Exit(1)

    _load_oui_database(oui_file)

    threshold_bps: float | None = None
    if alert_threshold is not None:
        threshold_bps = alert_threshold * ByteUnits.BYTES_PER_KB ** 2

    config = CaptureConfig(
        interface=interface,
        bpf_filter=filter_expr,
        packet_count=count,
        timeout_seconds=timeout,
        alert_threshold_bps=threshold_bps,
    )

    packets_captured: list[PacketInfo] = []
    stream_packets = verbose or show_vendor

    def on_packet(packet: PacketInfo) -> None:
        if stream_packets:
            print_packet(packet, show_vendor=show_vendor)
        if output:
            packets_captured.append(packet)

    def on_alert(sample: BandwidthSample) -> None:
        if threshold_bps is not None:
            print_bandwidth_alert(sample, threshold_bps)

    console.print(
        f"[cyan]Starting capture on {interface or 'all interfaces'}...[/cyan]"
    )
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")

    engine = CaptureEngine(
        config=config,
        on_packet=on_packet if stream_packets or output else None,
        on_alert=on_alert if threshold_bps is not None else None,
    )

    with GracefulCapture(engine) as cap:
        stats = cap.wait()

    console.print()
    print_capture_summary(stats)
    print_protocol_table(stats)
    print_top_talkers(stats)

    if output:
        export_to_json(stats, output, packets_captured)
        print_success(f"Results saved to {output}")


@app.command()
def analyze(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to analyze"),
    ],
    top_talkers: Annotated[
        int,
        typer.Option(
            "--top-talkers",
            "-t",
            help="Show top N talkers",
        ),
    ] = 10,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help="Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold green]Analyze[/bold green] packets from a PCAP file

    Examples:
        netanal analyze traffic.pcap
        netanal analyze traffic.pcap --top-talkers 20
        netanal analyze traffic.pcap --json
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    console.print(f"[cyan]Analyzing {pcap_file}...[/cyan]")

    stats, _ = _analyze_pcap_to_stats(pcap_file)

    if json_output:
        console.print(json.dumps(statistics_to_dict(stats), indent=2))
    else:
        print_capture_summary(stats)
        print_protocol_table(stats)
        print_top_talkers(stats, limit=top_talkers)


@app.command()
def stats(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to analyze"),
    ],
    bandwidth: Annotated[
        bool,
        typer.Option(
            "--bandwidth",
            "-b",
            help="Show bandwidth statistics",
        ),
    ] = False,
    protocols: Annotated[
        bool,
        typer.Option(
            "--protocols",
            "-p",
            help="Show protocol distribution",
        ),
    ] = False,
    endpoints: Annotated[
        bool,
        typer.Option(
            "--endpoints",
            "-e",
            help="Show endpoint statistics",
        ),
    ] = False,
    sizes: Annotated[
        bool,
        typer.Option(
            "--sizes",
            "-s",
            help="Show packet size distribution",
        ),
    ] = False,
) -> None:
    """
    [bold green]Display statistics[/bold green] from a PCAP file

    Examples:
        netanal stats traffic.pcap --bandwidth
        netanal stats traffic.pcap --protocols --endpoints
        netanal stats traffic.pcap --sizes
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    stats_result, _ = _analyze_pcap_to_stats(pcap_file)

    print_capture_summary(stats_result)

    if protocols or (not bandwidth and not endpoints and not sizes):
        print_protocol_table(stats_result)

    if endpoints:
        print_top_talkers(stats_result, limit=20)

    if bandwidth:
        print_bandwidth_stats(stats_result)

    if sizes:
        print_size_distribution(stats_result)


@app.command("export")
def export_cmd(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to export"),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Output file path",
        ),
    ],
    format_type: Annotated[
        ExportFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output format",
        ),
    ] = "json",
) -> None:
    """
    [bold green]Export[/bold green] capture data to CSV or JSON

    Examples:
        netanal export traffic.pcap -o results.json -f json
        netanal export traffic.pcap -o packets.csv -f csv
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    stats, packets = _analyze_pcap_to_stats(pcap_file)

    if format_type == "json":
        export_to_json(stats, output, packets)
    elif format_type == "csv":
        export_to_csv(stats, output, packets)

    print_success(f"Exported to {output}")


@app.command()
def chart(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to visualize"),
    ],
    chart_type: Annotated[
        ChartType,
        typer.Option(
            "--type",
            "-t",
            help="Chart type",
        ),
    ] = "all",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Output file path (for single chart)",
        ),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            "-d",
            help="Output directory (for all charts)",
        ),
    ] = None,
) -> None:
    """
    [bold green]Generate charts[/bold green] from capture data

    Examples:
        netanal chart traffic.pcap --type protocols -o protocols.png
        netanal chart traffic.pcap --type all -d ./charts/
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    stats, _ = _analyze_pcap_to_stats(pcap_file)

    if chart_type == "all":
        out_dir = output_dir or Path()
        generated = generate_all_charts(stats, out_dir)
        for path in generated:
            print_success(f"Generated {path}")
    else:
        if not output:
            output = Path(f"{chart_type}.png")

        if chart_type == "protocols":
            fig = create_protocol_bar_chart(stats)
        elif chart_type == "top-talkers":
            fig = create_top_talkers_chart(stats)
        elif chart_type == "size-histogram":
            fig = create_size_histogram(stats)
        else:
            fig = create_bandwidth_chart(stats)

        save_chart(fig, output)
        print_success(f"Generated {output}")


@app.command()
def tcp(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to analyze"),
    ],
    min_ports: Annotated[
        int,
        typer.Option(
            "--min-ports",
            help="Distinct ports from one source to flag a scan",
        ),
    ] = 15,
    window: Annotated[
        float,
        typer.Option(
            "--window",
            help="Time window (seconds) for scan detection",
        ),
    ] = 10.0,
) -> None:
    """
    [bold green]Track TCP connections[/bold green] and detect port scans

    Reconstructs handshakes and teardown from packet flags, then reports
    connection states, incomplete handshakes, long-lived connections, and
    SYN-scan sources.

    Examples:
        netanal tcp traffic.pcap
        netanal tcp traffic.pcap --min-ports 20 --window 5
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    packets = analyze_pcap_file(str(pcap_file))
    tcp_tracker, _ = _build_trackers(packets)

    console.print(f"[cyan]Analyzed {len(packets):,} packets[/cyan]")
    print_tcp_report(tcp_tracker)

    scans = tcp_tracker.detect_port_scans(
        min_ports=min_ports,
        window_seconds=window,
    )
    print_port_scans(scans)


@app.command()
def dns(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to analyze"),
    ],
    top: Annotated[
        int,
        typer.Option(
            "--top",
            "-n",
            help="Number of top domains to show",
        ),
    ] = 10,
) -> None:
    """
    [bold green]Correlate DNS[/bold green] queries with responses

    Matches responses to queries by transaction id, reporting latency,
    failure rate, the most-queried domains, and suspicious high-entropy
    lookups (possible DGA or DNS tunneling).

    Examples:
        netanal dns traffic.pcap
        netanal dns traffic.pcap --top 20
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    packets = analyze_pcap_file(str(pcap_file))
    _, dns_tracker = _build_trackers(packets)

    console.print(f"[cyan]Analyzed {len(packets):,} packets[/cyan]")
    print_dns_report(dns_tracker, limit=top)


@app.command()
def anomaly(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="PCAP file to analyze"),
    ],
    threshold: Annotated[
        float,
        typer.Option(
            "--threshold",
            "-z",
            help="Z-score threshold for flagging anomalies",
        ),
    ] = 3.0,
    learn_fraction: Annotated[
        float,
        typer.Option(
            "--learn-fraction",
            help="Fraction of samples used to learn the baseline",
        ),
    ] = 0.5,
    save_baseline: Annotated[
        Path | None,
        typer.Option(
            "--save-baseline",
            help="Save the learned baseline to a JSON file",
        ),
    ] = None,
    load_baseline: Annotated[
        Path | None,
        typer.Option(
            "--load-baseline",
            help="Load a baseline JSON instead of learning one",
        ),
    ] = None,
) -> None:
    """
    [bold green]Detect anomalies[/bold green] with statistical Z-scores

    Learns a baseline of bandwidth and packet-rate behaviour (or loads a
    saved one) and flags samples that deviate beyond the threshold.

    Examples:
        netanal anomaly traffic.pcap
        netanal anomaly traffic.pcap --threshold 2.5 --save-baseline base.json
        netanal anomaly traffic.pcap --load-baseline base.json
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    stats, _ = _analyze_pcap_to_stats(pcap_file)
    detector = AnomalyDetector(zscore_threshold=threshold)

    if load_baseline is not None:
        if not load_baseline.exists():
            print_error(f"Baseline file not found: {load_baseline}")
            raise typer.Exit(1)
        detector.load_baseline(load_baseline)
        anomalies = detector.detect_samples(stats.bandwidth_samples)
        anomalies.extend(
            detector.detect_protocol_shift(stats.protocol_distribution)
        )
    else:
        anomalies = detector.analyze(stats, learn_fraction=learn_fraction)

    if not detector.has_baseline:
        print_warning(
            "Not enough bandwidth samples to learn a baseline; "
            "capture a longer session for anomaly detection."
        )
        return

    print_anomalies(anomalies)

    if save_baseline is not None and detector.baseline is not None:
        detector.save_baseline(save_baseline)
        print_success(f"Saved baseline to {save_baseline}")


@app.command()
def encrypt(
    pcap_file: Annotated[
        Path,
        typer.Argument(help="File to encrypt"),
    ],
    password: Annotated[
        str,
        typer.Option(
            prompt=True,
            hide_input=True,
            confirmation_prompt=True,
            help="Encryption password",
        ),
    ],
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Output file (default: <file>.enc)",
        ),
    ] = None,
    allow_weak: Annotated[
        bool,
        typer.Option(
            "--allow-weak",
            help="Skip password strength enforcement",
        ),
    ] = False,
) -> None:
    """
    [bold green]Encrypt[/bold green] a capture file with AES-256-GCM

    Derives a key from the password with PBKDF2 and seals the file so it
    cannot be opened (in Wireshark or otherwise) without the password.

    Examples:
        netanal encrypt traffic.pcap
        netanal encrypt traffic.pcap -o secret.enc
    """
    if not pcap_file.exists():
        print_error(f"File not found: {pcap_file}")
        raise typer.Exit(1)

    try:
        out = encrypt_pcap(
            pcap_file,
            password,
            output=output,
            enforce_strength=not allow_weak,
        )
    except PcapCryptoError as exc:
        print_error(str(exc))
        raise typer.Exit(1) from exc

    print_success(f"Encrypted to {out}")


@app.command()
def decrypt(
    enc_file: Annotated[
        Path,
        typer.Argument(help="Encrypted file to decrypt"),
    ],
    password: Annotated[
        str,
        typer.Option(
            prompt=True,
            hide_input=True,
            help="Decryption password",
        ),
    ],
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Output file (default: strips .enc)",
        ),
    ] = None,
) -> None:
    """
    [bold green]Decrypt[/bold green] a file produced by 'encrypt'

    Examples:
        netanal decrypt traffic.pcap.enc
        netanal decrypt secret.enc -o traffic.pcap
    """
    if not enc_file.exists():
        print_error(f"File not found: {enc_file}")
        raise typer.Exit(1)

    try:
        out = decrypt_pcap(enc_file, password, output=output)
    except PcapCryptoError as exc:
        print_error(str(exc))
        raise typer.Exit(1) from exc

    print_success(f"Decrypted to {out}")


@app.command()
def interfaces() -> None:
    """
    [bold green]List[/bold green] available network interfaces
    """
    ifaces = get_available_interfaces()
    if not ifaces:
        print_warning("No interfaces found")
        raise typer.Exit(0)

    print_interfaces(ifaces)


if __name__ == "__main__":
    app()
