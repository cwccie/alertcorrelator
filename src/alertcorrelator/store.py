"""In-memory alert and incident store with persistence support."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from alertcorrelator.models import (
    Alert,
    AlertSource,
    Incident,
    IncidentStatus,
    MaintenanceWindow,
    Severity,
)

logger = logging.getLogger(__name__)


class AlertStore:
    """Central store for alerts, incidents, and maintenance windows."""

    def __init__(self) -> None:
        self._alerts: dict[str, Alert] = {}
        self._incidents: dict[str, Incident] = {}
        self._maintenance_windows: list[MaintenanceWindow] = {}
        self._fingerprint_index: dict[str, list[str]] = {}
        self._maintenance_windows = []

    @property
    def alerts(self) -> list[Alert]:
        """All alerts sorted by timestamp."""
        return sorted(self._alerts.values(), key=lambda a: a.timestamp)

    @property
    def incidents(self) -> list[Incident]:
        """All incidents sorted by creation time."""
        return sorted(self._incidents.values(), key=lambda i: i.created_at)

    def add_alert(self, alert: Alert) -> Alert:
        """Add an alert to the store. Returns the alert (possibly deduplicated)."""
        if self._is_suppressed(alert):
            alert.suppressed = True
            logger.info("Alert %s suppressed by maintenance window", alert.alert_id)

        existing_ids = self._fingerprint_index.get(alert.fingerprint, [])
        if existing_ids:
            existing = self._alerts.get(existing_ids[-1])
            if existing and not existing.suppressed:
                self._escalate_if_needed(existing, alert)
                logger.info(
                    "Duplicate alert %s (fingerprint %s), escalation checked",
                    alert.alert_id,
                    alert.fingerprint,
                )

        self._alerts[alert.alert_id] = alert
        self._fingerprint_index.setdefault(alert.fingerprint, []).append(alert.alert_id)
        return alert

    def get_alert(self, alert_id: str) -> Alert | None:
        """Retrieve an alert by ID."""
        return self._alerts.get(alert_id)

    def get_alerts_by_service(self, service: str) -> list[Alert]:
        """Get all alerts for a specific service."""
        return [a for a in self.alerts if a.service == service]

    def get_alerts_in_window(self, start: datetime, end: datetime) -> list[Alert]:
        """Get all alerts within a time window."""
        return [a for a in self.alerts if start <= a.timestamp <= end]

    def get_duplicate_count(self, fingerprint: str) -> int:
        """Get the number of alerts with a given fingerprint."""
        return len(self._fingerprint_index.get(fingerprint, []))

    def add_incident(self, incident: Incident) -> Incident:
        """Add an incident to the store."""
        self._incidents[incident.incident_id] = incident
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        """Retrieve an incident by ID."""
        return self._incidents.get(incident_id)

    def get_open_incidents(self) -> list[Incident]:
        """Get all incidents that are not resolved."""
        return [i for i in self.incidents if i.status != IncidentStatus.RESOLVED]

    def add_maintenance_window(self, window: MaintenanceWindow) -> None:
        """Register a maintenance window for alert suppression."""
        self._maintenance_windows.append(window)

    def _is_suppressed(self, alert: Alert) -> bool:
        """Check if an alert should be suppressed by an active maintenance window."""
        return any(
            w.is_active(alert.timestamp) and w.covers_service(alert.service)
            for w in self._maintenance_windows
        )

    @staticmethod
    def _escalate_if_needed(existing: Alert, new_alert: Alert) -> None:
        """Escalate severity on repeated alerts with same fingerprint."""
        if new_alert.severity > existing.severity:
            existing.severity = new_alert.severity

    def export_json(self) -> dict[str, Any]:
        """Export the full store state as a JSON-serializable dict."""
        return {
            "alerts": [a.to_dict() for a in self.alerts],
            "incidents": [i.to_dict() for i in self.incidents],
        }

    def save(self, path: str | Path) -> None:
        """Persist store to a JSON file."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w") as f:
            json.dump(self.export_json(), f, indent=2)
        logger.info("Store saved to %s", path)

    def load(self, path: str | Path) -> None:
        """Load store from a JSON file."""
        path = Path(path)
        if not path.exists():
            logger.warning("Store file %s not found, starting empty", path)
            return

        with path.open() as f:
            data = json.load(f)

        for alert_data in data.get("alerts", []):
            alert = Alert(
                alert_id=alert_data["alert_id"],
                source=AlertSource(alert_data["source"]),
                severity=Severity[alert_data["severity"]],
                timestamp=datetime.fromisoformat(alert_data["timestamp"]),
                service=alert_data["service"],
                title=alert_data["title"],
                description=alert_data.get("description", ""),
                labels=alert_data.get("labels", {}),
                fingerprint=alert_data.get("fingerprint", ""),
                suppressed=alert_data.get("suppressed", False),
            )
            self.add_alert(alert)

        logger.info("Loaded %d alerts from %s", len(self._alerts), path)
