"""Tests for core data models."""

from __future__ import annotations

from datetime import UTC, datetime

from alertcorrelator.models import (
    Alert,
    AlertSource,
    FailurePattern,
    Incident,
    MaintenanceWindow,
    PatternType,
    Severity,
)


class TestSeverity:
    def test_ordering(self) -> None:
        assert Severity.INFO < Severity.WARNING
        assert Severity.WARNING < Severity.ERROR
        assert Severity.ERROR < Severity.CRITICAL

    def test_max(self) -> None:
        assert max(Severity.INFO, Severity.CRITICAL) == Severity.CRITICAL

    def test_comparison_operators(self) -> None:
        assert Severity.INFO <= Severity.INFO
        assert Severity.CRITICAL >= Severity.ERROR
        assert not Severity.INFO > Severity.WARNING


class TestAlert:
    def test_fingerprint_generation(self) -> None:
        alert = Alert(
            alert_id="a1",
            source=AlertSource.PROMETHEUS,
            severity=Severity.ERROR,
            timestamp=datetime(2026, 1, 15, tzinfo=UTC),
            service="api",
            title="HighCPU",
        )
        assert len(alert.fingerprint) == 16
        assert alert.fingerprint.isalnum()

    def test_same_alert_same_fingerprint(self) -> None:
        kwargs = {
            "source": AlertSource.PROMETHEUS,
            "severity": Severity.ERROR,
            "timestamp": datetime(2026, 1, 15, tzinfo=UTC),
            "service": "api",
            "title": "HighCPU",
            "labels": {"env": "prod"},
        }
        a1 = Alert(alert_id="a1", **kwargs)
        a2 = Alert(alert_id="a2", **kwargs)
        assert a1.fingerprint == a2.fingerprint

    def test_different_service_different_fingerprint(self) -> None:
        ts = datetime(2026, 1, 15, tzinfo=UTC)
        a1 = Alert(
            alert_id="a1",
            source=AlertSource.PROMETHEUS,
            severity=Severity.ERROR,
            timestamp=ts,
            service="api",
            title="X",
        )
        a2 = Alert(
            alert_id="a2",
            source=AlertSource.PROMETHEUS,
            severity=Severity.ERROR,
            timestamp=ts,
            service="web",
            title="X",
        )
        assert a1.fingerprint != a2.fingerprint

    def test_to_dict(self, sample_alert: Alert) -> None:
        d = sample_alert.to_dict()
        assert d["alert_id"] == "test-001"
        assert d["source"] == "prometheus"
        assert d["severity"] == "ERROR"
        assert d["service"] == "api-gateway"


class TestIncident:
    def test_severity_from_alerts(self, sample_alert: Alert) -> None:
        incident = Incident(incident_id="INC-001")
        incident.add_alert(sample_alert)
        assert incident.severity == Severity.ERROR

    def test_services_affected(self, alert_factory) -> None:
        incident = Incident(incident_id="INC-001")
        incident.add_alert(alert_factory(service="api"))
        incident.add_alert(alert_factory(service="web"))
        incident.add_alert(alert_factory(service="api"))
        assert incident.services_affected == ["api", "web"]

    def test_empty_incident_severity(self) -> None:
        incident = Incident(incident_id="INC-001")
        assert incident.severity == Severity.INFO

    def test_timeline_grows_on_add(self, alert_factory) -> None:
        incident = Incident(incident_id="INC-001")
        incident.add_alert(alert_factory())
        incident.add_alert(alert_factory())
        assert len(incident.timeline) == 2


class TestMaintenanceWindow:
    def test_active_window(self) -> None:
        now = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)
        window = MaintenanceWindow(
            window_id="MW-001",
            services=["api"],
            start=datetime(2026, 1, 15, 11, 0, 0, tzinfo=UTC),
            end=datetime(2026, 1, 15, 13, 0, 0, tzinfo=UTC),
        )
        assert window.is_active(now)
        assert window.covers_service("api")
        assert not window.covers_service("web")

    def test_wildcard_service(self) -> None:
        window = MaintenanceWindow(
            window_id="MW-002",
            services=["*"],
            start=datetime(2026, 1, 15, tzinfo=UTC),
            end=datetime(2026, 1, 16, tzinfo=UTC),
        )
        assert window.covers_service("anything")


class TestFailurePattern:
    def test_to_dict(self) -> None:
        pattern = FailurePattern(
            pattern_type=PatternType.CASCADE,
            confidence=0.85,
            alert_ids=["a1", "a2"],
            description="Test cascade",
        )
        d = pattern.to_dict()
        assert d["pattern_type"] == "cascade"
        assert d["confidence"] == 0.85
