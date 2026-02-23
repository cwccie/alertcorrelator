"""Tests for incident management."""

from __future__ import annotations

from alertcorrelator.incidents import IncidentManager
from alertcorrelator.models import (
    FailurePattern,
    Incident,
    IncidentStatus,
    PatternType,
)
from alertcorrelator.store import AlertStore


class TestIncidentManager:
    def test_get_summary_empty(self, empty_store: AlertStore) -> None:
        manager = IncidentManager(empty_store)
        summary = manager.get_summary()
        assert summary["total_incidents"] == 0
        assert summary["total_alerts"] == 0

    def test_resolve_incident(self, alert_factory, empty_store: AlertStore) -> None:
        incident = Incident(incident_id="INC-001")
        incident.add_alert(alert_factory(service="api"))
        empty_store.add_incident(incident)
        manager = IncidentManager(empty_store)
        resolved = manager.resolve_incident("INC-001")
        assert resolved is not None
        assert resolved.status == IncidentStatus.RESOLVED

    def test_resolve_nonexistent(self, empty_store: AlertStore) -> None:
        manager = IncidentManager(empty_store)
        assert manager.resolve_incident("INC-FAKE") is None

    def test_apply_patterns(self, alert_factory, empty_store: AlertStore) -> None:
        incident = Incident(incident_id="INC-001")
        a1 = alert_factory(service="api")
        a2 = alert_factory(service="db")
        incident.add_alert(a1)
        incident.add_alert(a2)
        empty_store.add_incident(incident)

        pattern = FailurePattern(
            pattern_type=PatternType.CASCADE,
            confidence=0.9,
            alert_ids=[a1.alert_id, a2.alert_id],
            description="Test cascade",
        )
        manager = IncidentManager(empty_store)
        manager.apply_patterns(incident, [pattern])
        assert PatternType.CASCADE in incident.patterns

    def test_reconstruct_timeline(self, alert_factory, empty_store: AlertStore) -> None:
        incident = Incident(incident_id="INC-001")
        incident.add_alert(alert_factory(service="api", offset_seconds=0))
        incident.add_alert(alert_factory(service="web", offset_seconds=10))
        empty_store.add_incident(incident)
        manager = IncidentManager(empty_store)
        timeline = manager.reconstruct_timeline("INC-001")
        assert len(timeline) >= 2
        assert timeline[0]["type"] == "alert"
