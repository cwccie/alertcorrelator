"""Tests for pattern detection."""

from __future__ import annotations

from alertcorrelator.models import PatternType, Severity
from alertcorrelator.patterns import PatternDetector
from alertcorrelator.topology import ServiceTopology


class TestPatternDetector:
    def test_detect_burst(self, alert_factory) -> None:
        alerts = [alert_factory(service="api", offset_seconds=i) for i in range(8)]
        detector = PatternDetector(burst_threshold=5, burst_window_seconds=60)
        patterns = detector.detect_bursts(alerts)
        assert len(patterns) >= 1
        assert patterns[0].pattern_type == PatternType.BURST

    def test_no_burst_below_threshold(self, alert_factory) -> None:
        alerts = [alert_factory(service="api", offset_seconds=i * 100) for i in range(3)]
        detector = PatternDetector(burst_threshold=5)
        patterns = detector.detect_bursts(alerts)
        assert len(patterns) == 0

    def test_detect_cascade(self, alert_factory, sample_topology: ServiceTopology) -> None:
        alerts = [
            alert_factory(
                service="database",
                severity=Severity.CRITICAL,
                offset_seconds=0,
            ),
            alert_factory(
                service="user-service",
                severity=Severity.ERROR,
                offset_seconds=5,
            ),
            alert_factory(
                service="api-gateway",
                severity=Severity.ERROR,
                offset_seconds=10,
            ),
        ]
        detector = PatternDetector(topology=sample_topology)
        patterns = detector.detect_cascades(alerts)
        assert len(patterns) >= 1
        assert patterns[0].pattern_type == PatternType.CASCADE
        assert patterns[0].metadata["root_service"] == "database"

    def test_detect_periodic(self, alert_factory) -> None:
        alerts = [
            alert_factory(
                service="api",
                title="CronFail",
                offset_seconds=i * 3600,
                labels={"env": "prod"},
            )
            for i in range(5)
        ]
        detector = PatternDetector(
            periodicity_min_occurrences=3,
            periodicity_tolerance=0.3,
        )
        patterns = detector.detect_periodic(alerts)
        assert len(patterns) >= 1
        assert patterns[0].pattern_type == PatternType.PERIODIC
        mean = patterns[0].metadata["mean_interval_seconds"]
        assert mean == 3600.0

    def test_detect_correlated(self, alert_factory) -> None:
        alerts = []
        for i in range(4):
            alerts.append(
                alert_factory(
                    service="api",
                    title=f"API-{i}",
                    offset_seconds=i * 120,
                )
            )
            alerts.append(
                alert_factory(
                    service="db",
                    title=f"DB-{i}",
                    offset_seconds=i * 120 + 5,
                )
            )
        detector = PatternDetector()
        patterns = detector.detect_correlated(alerts)
        assert len(patterns) >= 1
        correlated = [p for p in patterns if p.pattern_type == PatternType.CORRELATED]
        assert len(correlated) >= 1

    def test_detect_all(self, alert_factory, sample_topology: ServiceTopology) -> None:
        alerts = [alert_factory(service="api", offset_seconds=i) for i in range(10)]
        detector = PatternDetector(topology=sample_topology, burst_threshold=5)
        patterns = detector.detect_all(alerts)
        assert len(patterns) >= 1

    def test_empty_alerts(self) -> None:
        detector = PatternDetector()
        assert detector.detect_all([]) == []
