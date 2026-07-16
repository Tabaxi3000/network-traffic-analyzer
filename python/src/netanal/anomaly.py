"""
anomaly.py

Statistical anomaly detection for network traffic

Learns a baseline of normal behaviour - bandwidth, packet rate, and
protocol mix - then flags samples that deviate from it using Z-scores.
A Z-score measures how many standard deviations a value sits from the
learned mean, so a spike three or more deviations out is reported as an
anomaly. This is the same statistical-process-control idea behind bandwidth
spike detection, protocol-shift alerts (e.g. a sudden UDP flood), and
volumetric DDoS detection. Baselines can be saved to disk and reloaded so
detection survives restarts.

Key exports:
  BaselineMetrics - Learned mean/stddev for bandwidth and packet rate plus protocol ratios
  Anomaly - A single detected deviation with metric, value, Z-score, and severity
  AnomalyDetector - Learns a baseline and detects anomalies against it
  calculate_zscore() / is_anomaly() - Z-score helpers

Connects to:
  models.py - consumes BandwidthSample and CaptureStatistics, imports Protocol
  constants.py - imports AnomalyDefaults for thresholds and window sizes
  main.py - reported by the anomaly command
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from netanal.constants import AnomalyDefaults
from netanal.models import BandwidthSample, CaptureStatistics, Protocol

SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"


def _mean(values: list[float]) -> float:
    """
    Arithmetic mean of a list, 0.0 when empty
    """
    return sum(values) / len(values) if values else 0.0


def _stddev(values: list[float], mean: float) -> float:
    """
    Population standard deviation about a known mean
    """
    if len(values) < 2:
        return 0.0
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance)


def calculate_zscore(value: float, mean: float, stddev: float) -> float:
    """
    Z-score of a value against a mean and standard deviation

    Returns 0.0 when the standard deviation is zero (no observed spread).
    """
    if stddev == 0:
        return 0.0
    return (value - mean) / stddev


def is_anomaly(
    zscore: float,
    threshold: float = AnomalyDefaults.ZSCORE_THRESHOLD,
) -> bool:
    """
    Whether a Z-score's magnitude exceeds the anomaly threshold
    """
    return abs(zscore) > threshold


def _severity(zscore: float, threshold: float) -> str:
    """
    Bucket a Z-score magnitude into low / medium / high severity
    """
    magnitude = abs(zscore)
    if magnitude >= threshold * 2:
        return SEVERITY_HIGH
    if magnitude >= threshold * 1.5:
        return SEVERITY_MEDIUM
    return SEVERITY_LOW


@dataclass(slots=True)
class BaselineMetrics:
    """
    Learned baseline of normal traffic behaviour
    """
    bandwidth_mean: float = 0.0
    bandwidth_stddev: float = 0.0
    pps_mean: float = 0.0
    pps_stddev: float = 0.0
    protocol_ratios: dict[str, float] = field(default_factory=dict)
    sample_count: int = 0

    def to_dict(self) -> dict[str, object]:
        """
        Serialize the baseline to a JSON-compatible dict
        """
        return {
            "bandwidth_mean": self.bandwidth_mean,
            "bandwidth_stddev": self.bandwidth_stddev,
            "pps_mean": self.pps_mean,
            "pps_stddev": self.pps_stddev,
            "protocol_ratios": self.protocol_ratios,
            "sample_count": self.sample_count,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> BaselineMetrics:
        """
        Reconstruct a baseline from a serialized dict
        """
        return cls(
            bandwidth_mean=float(data.get("bandwidth_mean", 0.0)),  # type: ignore[arg-type]
            bandwidth_stddev=float(data.get("bandwidth_stddev", 0.0)),  # type: ignore[arg-type]
            pps_mean=float(data.get("pps_mean", 0.0)),  # type: ignore[arg-type]
            pps_stddev=float(data.get("pps_stddev", 0.0)),  # type: ignore[arg-type]
            protocol_ratios=dict(data.get("protocol_ratios", {})),  # type: ignore[arg-type]
            sample_count=int(data.get("sample_count", 0)),  # type: ignore[arg-type]
        )


@dataclass(slots=True)
class Anomaly:
    """
    A single detected deviation from the baseline
    """
    timestamp: float
    metric: str
    value: float
    expected: float
    zscore: float
    severity: str
    description: str


class AnomalyDetector:
    """
    Learns a traffic baseline and detects deviations from it
    """

    def __init__(
        self,
        zscore_threshold: float = AnomalyDefaults.ZSCORE_THRESHOLD,
        min_samples: int = AnomalyDefaults.MIN_BASELINE_SAMPLES,
    ) -> None:
        """
        Initialize the detector with Z-score threshold and minimum samples
        """
        self._threshold = zscore_threshold
        self._min_samples = min_samples
        self.baseline: BaselineMetrics | None = None

    @property
    def has_baseline(self) -> bool:
        """
        Whether a usable baseline has been learned or loaded
        """
        return (
            self.baseline is not None
            and self.baseline.sample_count >= self._min_samples
        )

    def build_baseline(
        self,
        samples: list[BandwidthSample],
        protocol_distribution: dict[Protocol, int] | None = None,
    ) -> BaselineMetrics:
        """
        Learn a baseline from bandwidth samples and a protocol distribution
        """
        bps = [s.bytes_per_second for s in samples]
        pps = [s.packets_per_second for s in samples]

        bandwidth_mean = _mean(bps)
        pps_mean = _mean(pps)

        ratios: dict[str, float] = {}
        if protocol_distribution:
            total = sum(protocol_distribution.values())
            if total > 0:
                ratios = {
                    proto.value: count / total
                    for proto, count in protocol_distribution.items()
                }

        self.baseline = BaselineMetrics(
            bandwidth_mean=bandwidth_mean,
            bandwidth_stddev=_stddev(bps, bandwidth_mean),
            pps_mean=pps_mean,
            pps_stddev=_stddev(pps, pps_mean),
            protocol_ratios=ratios,
            sample_count=len(samples),
        )
        return self.baseline

    def detect_sample(self, sample: BandwidthSample) -> list[Anomaly]:
        """
        Detect bandwidth and packet-rate anomalies in a single sample
        """
        if self.baseline is None:
            return []

        anomalies: list[Anomaly] = []

        bw_z = calculate_zscore(
            sample.bytes_per_second,
            self.baseline.bandwidth_mean,
            self.baseline.bandwidth_stddev,
        )
        if is_anomaly(bw_z, self._threshold):
            anomalies.append(
                Anomaly(
                    timestamp=sample.timestamp,
                    metric="bandwidth",
                    value=sample.bytes_per_second,
                    expected=self.baseline.bandwidth_mean,
                    zscore=bw_z,
                    severity=_severity(bw_z, self._threshold),
                    description=(
                        f"Bandwidth {sample.bytes_per_second:.0f} B/s is "
                        f"{bw_z:+.1f}σ from baseline "
                        f"{self.baseline.bandwidth_mean:.0f} B/s"
                    ),
                )
            )

        pps_z = calculate_zscore(
            sample.packets_per_second,
            self.baseline.pps_mean,
            self.baseline.pps_stddev,
        )
        if is_anomaly(pps_z, self._threshold):
            anomalies.append(
                Anomaly(
                    timestamp=sample.timestamp,
                    metric="packet_rate",
                    value=sample.packets_per_second,
                    expected=self.baseline.pps_mean,
                    zscore=pps_z,
                    severity=_severity(pps_z, self._threshold),
                    description=(
                        f"Packet rate {sample.packets_per_second:.0f} p/s is "
                        f"{pps_z:+.1f}σ from baseline "
                        f"{self.baseline.pps_mean:.0f} p/s"
                    ),
                )
            )

        return anomalies

    def detect_samples(
        self,
        samples: list[BandwidthSample],
    ) -> list[Anomaly]:
        """
        Detect anomalies across a sequence of bandwidth samples
        """
        anomalies: list[Anomaly] = []
        for sample in samples:
            anomalies.extend(self.detect_sample(sample))
        return anomalies

    def detect_protocol_shift(
        self,
        protocol_distribution: dict[Protocol, int],
        min_delta: float = 0.25,
        timestamp: float = 0.0,
    ) -> list[Anomaly]:
        """
        Flag protocols whose share shifted sharply from the baseline

        Any protocol whose ratio moved by at least ``min_delta`` (absolute)
        relative to the learned baseline is reported.
        """
        if self.baseline is None or not self.baseline.protocol_ratios:
            return []

        total = sum(protocol_distribution.values())
        if total == 0:
            return []

        current = {
            proto.value: count / total
            for proto, count in protocol_distribution.items()
        }

        anomalies: list[Anomaly] = []
        names = set(current) | set(self.baseline.protocol_ratios)
        for name in names:
            base_ratio = self.baseline.protocol_ratios.get(name, 0.0)
            cur_ratio = current.get(name, 0.0)
            delta = cur_ratio - base_ratio
            if abs(delta) >= min_delta:
                anomalies.append(
                    Anomaly(
                        timestamp=timestamp,
                        metric=f"protocol_ratio:{name}",
                        value=cur_ratio,
                        expected=base_ratio,
                        zscore=0.0,
                        severity=SEVERITY_HIGH if abs(delta) >= 0.5 else SEVERITY_MEDIUM,
                        description=(
                            f"{name} share moved {delta:+.0%} "
                            f"(baseline {base_ratio:.0%} -> now {cur_ratio:.0%})"
                        ),
                    )
                )
        return sorted(anomalies, key=lambda a: abs(a.value - a.expected), reverse=True)

    def analyze(
        self,
        stats: CaptureStatistics,
        learn_fraction: float = 0.5,
    ) -> list[Anomaly]:
        """
        Split a capture's samples into a learning and detection window

        Convenience for offline pcap analysis: the earliest ``learn_fraction``
        of bandwidth samples train the baseline and the remainder are scanned
        for anomalies.
        """
        samples = stats.bandwidth_samples
        if len(samples) < self._min_samples * 2:
            return []

        split = max(self._min_samples, int(len(samples) * learn_fraction))
        self.build_baseline(samples[:split], stats.protocol_distribution)
        return self.detect_samples(samples[split:])

    def save_baseline(self, path: Path) -> None:
        """
        Persist the learned baseline to a JSON file
        """
        if self.baseline is None:
            raise ValueError("no baseline to save")
        path.write_text(
            json.dumps(self.baseline.to_dict(), indent=2),
            encoding="utf-8",
        )

    def load_baseline(self, path: Path) -> BaselineMetrics:
        """
        Load a previously saved baseline from a JSON file
        """
        data = json.loads(path.read_text(encoding="utf-8"))
        self.baseline = BaselineMetrics.from_dict(data)
        return self.baseline


__all__ = [
    "Anomaly",
    "AnomalyDetector",
    "BaselineMetrics",
    "SEVERITY_HIGH",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "calculate_zscore",
    "is_anomaly",
]
