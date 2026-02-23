"""Tests for deduplication engine."""

from __future__ import annotations

from datetime import datetime, timedelta

from alertcorrelator.dedup import DeduplicationEngine
from alertcorrelator.models import Alert, AlertSource, Severity
from alertcorrelator.store import AlertStore


class TestDeduplicationEngine:
    def test_process_single_alert(self, sample_alert: Alert, empty_store: AlertStore) -> None:
        dedup = DeduplicationEngine(empty_store)
        result = dedup.process(sample_alert)
        assert not result.suppressed
        stats = dedup.get_dedup_stats()
        assert stats["total_alerts"] == 1

    def test_duplicate_counting(self, empty_store: AlertStore, base_time: datetime) -> None:
        dedup = DeduplicationEngine(empty_store)
        for i in range(5):
            alert = Alert(
                alert_id=f"dup-{i}",
                source=AlertSource.PROMETHEUS,
                severity=Severity.WARNING,
                timestamp=base_time + timedelta(seconds=i),
                service="api",
                title="SameAlert",
            )
            dedup.process(alert)
        stats = dedup.get_dedup_stats()
        assert stats["total_alerts"] == 5
        assert stats["unique_fingerprints"] == 1
        assert stats["duplicates"] == 4

    def test_escalation_on_repeated_alerts(
        self, empty_store: AlertStore, base_time: datetime
    ) -> None:
        dedup = DeduplicationEngine(empty_store)
        dedup.ESCALATION_THRESHOLD = 2
        result = None
        for i in range(4):
            alert = Alert(
                alert_id=f"esc-{i}",
                source=AlertSource.PROMETHEUS,
                severity=Severity.WARNING,
                timestamp=base_time + timedelta(seconds=i),
                service="api",
                title="EscalatingAlert",
            )
            result = dedup.process(alert)
        assert result is not None
        assert result.severity.value >= Severity.WARNING.value

    def test_maintenance_suppression(self, empty_store: AlertStore, base_time: datetime) -> None:
        dedup = DeduplicationEngine(empty_store)
        dedup.add_maintenance_window(
            window_id="MW-001",
            services=["api"],
            start=base_time - timedelta(minutes=5),
            end=base_time + timedelta(minutes=5),
        )
        alert = Alert(
            alert_id="maint-alert",
            source=AlertSource.PROMETHEUS,
            severity=Severity.ERROR,
            timestamp=base_time,
            service="api",
            title="ShouldBeSuppressed",
        )
        result = dedup.process(alert)
        assert result.suppressed is True
