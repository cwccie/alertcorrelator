"""Tests for the alert store."""

from __future__ import annotations

from datetime import datetime, timedelta

from alertcorrelator.models import (
    Alert,
    AlertSource,
    MaintenanceWindow,
    Severity,
)
from alertcorrelator.store import AlertStore


class TestAlertStore:
    def test_add_and_retrieve(self, sample_alert: Alert, empty_store: AlertStore) -> None:
        empty_store.add_alert(sample_alert)
        retrieved = empty_store.get_alert("test-001")
        assert retrieved is not None
        assert retrieved.alert_id == "test-001"

    def test_alerts_sorted_by_timestamp(self, alert_factory, empty_store: AlertStore) -> None:
        a3 = alert_factory(offset_seconds=30)
        a1 = alert_factory(offset_seconds=0)
        a2 = alert_factory(offset_seconds=15)
        empty_store.add_alert(a3)
        empty_store.add_alert(a1)
        empty_store.add_alert(a2)
        alerts = empty_store.alerts
        timestamps = [a.timestamp for a in alerts]
        assert timestamps == sorted(timestamps)

    def test_get_alerts_by_service(self, alert_factory, empty_store: AlertStore) -> None:
        empty_store.add_alert(alert_factory(service="api"))
        empty_store.add_alert(alert_factory(service="web"))
        empty_store.add_alert(alert_factory(service="api"))
        api_alerts = empty_store.get_alerts_by_service("api")
        assert len(api_alerts) == 2

    def test_get_alerts_in_window(
        self,
        alert_factory,
        empty_store: AlertStore,
        base_time: datetime,
    ) -> None:
        empty_store.add_alert(alert_factory(offset_seconds=0))
        empty_store.add_alert(alert_factory(offset_seconds=60))
        empty_store.add_alert(alert_factory(offset_seconds=120))
        empty_store.add_alert(alert_factory(offset_seconds=300))
        windowed = empty_store.get_alerts_in_window(
            base_time,
            base_time + timedelta(seconds=100),
        )
        assert len(windowed) == 2

    def test_fingerprint_dedup_count(self, empty_store: AlertStore, base_time: datetime) -> None:
        for i in range(3):
            alert = Alert(
                alert_id=f"dup-{i}",
                source=AlertSource.PROMETHEUS,
                severity=Severity.WARNING,
                timestamp=base_time + timedelta(seconds=i),
                service="api",
                title="SameAlert",
                labels={"env": "prod"},
            )
            empty_store.add_alert(alert)
        fp = empty_store.alerts[0].fingerprint
        assert empty_store.get_duplicate_count(fp) == 3

    def test_maintenance_suppression(self, empty_store: AlertStore, base_time: datetime) -> None:
        window = MaintenanceWindow(
            window_id="MW-001",
            services=["api"],
            start=base_time - timedelta(minutes=5),
            end=base_time + timedelta(minutes=5),
        )
        empty_store.add_maintenance_window(window)
        alert = Alert(
            alert_id="maint-1",
            source=AlertSource.PROMETHEUS,
            severity=Severity.ERROR,
            timestamp=base_time,
            service="api",
            title="ShouldBeSuppressed",
        )
        result = empty_store.add_alert(alert)
        assert result.suppressed is True

    def test_save_and_load(self, alert_factory, empty_store: AlertStore, tmp_path) -> None:
        empty_store.add_alert(alert_factory(service="api", title="A"))
        empty_store.add_alert(alert_factory(service="web", title="B"))
        path = tmp_path / "store.json"
        empty_store.save(path)

        new_store = AlertStore()
        new_store.load(path)
        assert len(new_store.alerts) == 2

    def test_export_json(self, alert_factory, empty_store: AlertStore) -> None:
        empty_store.add_alert(alert_factory())
        data = empty_store.export_json()
        assert "alerts" in data
        assert "incidents" in data
        assert len(data["alerts"]) == 1
