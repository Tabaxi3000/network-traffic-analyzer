"""
test_anomaly.py

Tests for statistical anomaly detection

Covers Z-score computation, baseline learning, bandwidth and packet-rate
anomaly detection, protocol-shift detection, the learn/detect split helper,
and baseline persistence round-trips.

Connects to:
  anomaly.py - AnomalyDetector and helpers under test
  models.py - BandwidthSample, CaptureStatistics, Protocol
"""

import pytest

from netanal.anomaly import (
    AnomalyDetector,
    calculate_zscore,
    is_anomaly,
)
from netanal.models import BandwidthSample, CaptureStatistics, Protocol


def _samples(values, pps=10.0):
    """
    Build bandwidth samples from a list of byte-rate values
    """
    return [
        BandwidthSample(timestamp=float(i), bytes_per_second=v, packets_per_second=pps)
        for i, v in enumerate(values)
    ]


class TestZScore:
    """
    Tests for the Z-score helpers
    """
    def test_zscore_basic(self):
        assert calculate_zscore(120, 100, 10) == pytest.approx(2.0)

    def test_zscore_zero_stddev(self):
        assert calculate_zscore(120, 100, 0) == 0.0

    def test_is_anomaly_threshold(self):
        assert is_anomaly(3.5, threshold=3.0)
        assert not is_anomaly(2.5, threshold=3.0)


class TestBaseline:
    """
    Tests for baseline learning
    """
    def test_build_baseline(self):
        detector = AnomalyDetector()
        detector.build_baseline(_samples([100, 110, 90, 100, 105]),
                                {Protocol.TCP: 80, Protocol.UDP: 20})
        assert detector.has_baseline
        assert detector.baseline.bandwidth_mean == pytest.approx(101.0)
        assert detector.baseline.protocol_ratios["TCP"] == pytest.approx(0.8)

    def test_insufficient_samples_no_baseline(self):
        detector = AnomalyDetector(min_samples=5)
        detector.build_baseline(_samples([100, 110]))
        assert not detector.has_baseline


class TestDetection:
    """
    Tests for anomaly detection
    """
    def test_bandwidth_spike_detected(self):
        detector = AnomalyDetector()
        detector.build_baseline(_samples([100, 110, 90, 100, 105, 95]))
        anomalies = detector.detect_samples(_samples([100000]))
        metrics = {a.metric for a in anomalies}
        assert "bandwidth" in metrics

    def test_normal_sample_not_flagged(self):
        detector = AnomalyDetector()
        detector.build_baseline(_samples([100, 110, 90, 100, 105, 95]))
        anomalies = detector.detect_samples(_samples([102]))
        assert anomalies == []

    def test_protocol_shift_detected(self):
        detector = AnomalyDetector()
        detector.build_baseline(_samples([100, 110, 90, 100, 105]),
                                {Protocol.TCP: 80, Protocol.UDP: 20})
        shift = detector.detect_protocol_shift({Protocol.UDP: 90, Protocol.TCP: 10})
        assert any(a.metric.startswith("protocol_ratio") for a in shift)

    def test_analyze_split(self):
        detector = AnomalyDetector(min_samples=3)
        # realistic varied baseline (Z-scores need non-zero variance) then a spike
        values = [100, 120, 90, 110, 95, 105, 100, 115, 88, 102] + [50000]
        stats = CaptureStatistics(bandwidth_samples=_samples(values))
        anomalies = detector.analyze(stats, learn_fraction=0.5)
        assert any(a.metric == "bandwidth" for a in anomalies)


class TestPersistence:
    """
    Tests for baseline save/load
    """
    def test_save_and_load_roundtrip(self, tmp_path):
        detector = AnomalyDetector()
        detector.build_baseline(_samples([100, 110, 90, 100, 105]),
                                {Protocol.TCP: 80, Protocol.UDP: 20})
        path = tmp_path / "baseline.json"
        detector.save_baseline(path)

        loaded = AnomalyDetector()
        baseline = loaded.load_baseline(path)
        assert baseline.bandwidth_mean == detector.baseline.bandwidth_mean
        assert baseline.protocol_ratios == detector.baseline.protocol_ratios

    def test_save_without_baseline_raises(self, tmp_path):
        detector = AnomalyDetector()
        with pytest.raises(ValueError):
            detector.save_baseline(tmp_path / "x.json")
