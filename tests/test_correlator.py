"""Tests for the correlation engine."""

from __future__ import annotations

from alertcorrelator.correlator import CorrelationEngine
from alertcorrelator.models import Severity
from alertcorrelator.store import AlertStore
from alertcorrelator.topology import ServiceTopology


class TestCorrelationEngine:
    def test_single_alert_creates_incident(self, alert_factory, empty_store: AlertStore) -> None:
        alert = alert_factory(service="api", offset_seconds=0)
        empty_store.add_alert(alert)
        engine = CorrelationEngine(empty_store)
        incidents = engine.correlate()
        assert len(incidents) == 1
        assert len(incidents[0].alerts) == 1

    def test_temporal_grouping(self, alert_factory, empty_store: AlertStore) -> None:
        for i in range(3):
            empty_store.add_alert(
                alert_factory(
                    service="api",
                    title=f"Alert{i}",
                    offset_seconds=i * 10,
                )
            )
        engine = CorrelationEngine(empty_store, time_window_seconds=60)
        incidents = engine.correlate()
        assert len(incidents) == 1
        assert len(incidents[0].alerts) == 3

    def test_separate_time_windows(self, alert_factory, empty_store: AlertStore) -> None:
        empty_store.add_alert(alert_factory(service="api", offset_seconds=0))
        empty_store.add_alert(alert_factory(service="web", offset_seconds=600))
        engine = CorrelationEngine(empty_store, time_window_seconds=60)
        incidents = engine.correlate()
        assert len(incidents) == 2

    def test_topology_correlation(
        self,
        alert_factory,
        empty_store: AlertStore,
        sample_topology: ServiceTopology,
    ) -> None:
        empty_store.add_alert(
            alert_factory(
                service="database",
                severity=Severity.CRITICAL,
                offset_seconds=0,
            )
        )
        empty_store.add_alert(
            alert_factory(
                service="user-service",
                severity=Severity.ERROR,
                offset_seconds=5,
            )
        )
        engine = CorrelationEngine(empty_store, sample_topology, time_window_seconds=60)
        incidents = engine.correlate()
        assert len(incidents) == 1
        assert len(incidents[0].alerts) == 2

    def test_root_cause_assignment(
        self,
        alert_factory,
        empty_store: AlertStore,
        sample_topology: ServiceTopology,
    ) -> None:
        empty_store.add_alert(
            alert_factory(
                service="database",
                severity=Severity.CRITICAL,
                offset_seconds=0,
            )
        )
        empty_store.add_alert(
            alert_factory(
                service="api-gateway",
                severity=Severity.ERROR,
                offset_seconds=5,
            )
        )
        engine = CorrelationEngine(empty_store, sample_topology, time_window_seconds=60)
        incidents = engine.correlate()
        assert incidents[0].root_cause is not None
        assert incidents[0].root_cause.service == "database"

    def test_suppressed_alerts_excluded(self, alert_factory, empty_store: AlertStore) -> None:
        alert = alert_factory(service="api")
        alert.suppressed = True
        empty_store.add_alert(alert)
        engine = CorrelationEngine(empty_store)
        incidents = engine.correlate()
        assert len(incidents) == 0

    def test_correlation_stats(self, alert_factory, empty_store: AlertStore) -> None:
        for i in range(3):
            empty_store.add_alert(alert_factory(service="api", offset_seconds=i))
        engine = CorrelationEngine(empty_store, time_window_seconds=60)
        engine.correlate()
        stats = engine.get_correlation_stats()
        assert stats["total_alerts"] == 3
        assert stats["total_incidents"] >= 1
