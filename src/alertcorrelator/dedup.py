"""Alert deduplication and suppression engine.

Handles fingerprint-based deduplication, severity escalation on
repeated alerts, and maintenance window suppression.
"""

from __future__ import annotations

import logging
from datetime import datetime

from alertcorrelator.models import Alert, MaintenanceWindow, Severity
from alertcorrelator.store import AlertStore

logger = logging.getLogger(__name__)


class DeduplicationEngine:
    """Manages alert deduplication, escalation, and suppression."""

    # After this many duplicates, escalate severity by one level
    ESCALATION_THRESHOLD = 3

    def __init__(self, store: AlertStore) -> None:
        self._store = store

    def process(self, alert: Alert) -> Alert:
        """Process an alert through the dedup pipeline.

        1. Check maintenance window suppression
        2. Check fingerprint duplicates
        3. Escalate severity if threshold met
        4. Add to store
        """
        alert = self._store.add_alert(alert)
        dup_count = self._store.get_duplicate_count(alert.fingerprint)

        if dup_count > 1 and not alert.suppressed:
            self._check_escalation(alert, dup_count)

        return alert

    def _check_escalation(self, alert: Alert, dup_count: int) -> None:
        """Escalate alert severity based on duplicate count."""
        escalation_levels = dup_count // self.ESCALATION_THRESHOLD
        if escalation_levels <= 0:
            return

        original_severity = alert.severity
        new_severity = self._escalate_severity(alert.severity, escalation_levels)

        if new_severity != original_severity:
            alert.severity = new_severity
            logger.info(
                "Escalated alert %s from %s to %s (dup count: %d)",
                alert.alert_id,
                original_severity.name,
                new_severity.name,
                dup_count,
            )

    @staticmethod
    def _escalate_severity(current: Severity, levels: int) -> Severity:
        """Escalate severity by N levels, capped at CRITICAL."""
        new_value = min(current.value + levels, Severity.CRITICAL.value)
        return Severity(new_value)

    def add_maintenance_window(
        self,
        window_id: str,
        services: list[str],
        start: datetime,
        end: datetime,
        reason: str = "",
    ) -> MaintenanceWindow:
        """Register a maintenance window for alert suppression."""
        window = MaintenanceWindow(
            window_id=window_id,
            services=services,
            start=start,
            end=end,
            reason=reason,
        )
        self._store.add_maintenance_window(window)
        logger.info(
            "Maintenance window %s registered for %s (%s to %s)",
            window_id,
            services,
            start.isoformat(),
            end.isoformat(),
        )
        return window

    def get_dedup_stats(self) -> dict[str, int]:
        """Return deduplication statistics."""
        alerts = self._store.alerts
        unique_fingerprints = {a.fingerprint for a in alerts}
        suppressed = sum(1 for a in alerts if a.suppressed)
        return {
            "total_alerts": len(alerts),
            "unique_fingerprints": len(unique_fingerprints),
            "duplicates": len(alerts) - len(unique_fingerprints),
            "suppressed": suppressed,
        }
