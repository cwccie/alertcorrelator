"""Incident management -- creation, grouping, timeline, root cause."""

from __future__ import annotations

import logging
from typing import Any

from alertcorrelator.models import (
    FailurePattern,
    Incident,
    IncidentStatus,
    PatternType,
)
from alertcorrelator.store import AlertStore
from alertcorrelator.topology import ServiceTopology

logger = logging.getLogger(__name__)


class IncidentManager:
    """High-level incident operations on top of the store."""

    def __init__(
        self,
        store: AlertStore,
        topology: ServiceTopology | None = None,
    ) -> None:
        self._store = store
        self._topology = topology or ServiceTopology()

    def get_all_incidents(self) -> list[Incident]:
        """Return all incidents."""
        return self._store.incidents

    def get_open_incidents(self) -> list[Incident]:
        """Return all open (non-resolved) incidents."""
        return self._store.get_open_incidents()

    def get_incident(self, incident_id: str) -> Incident | None:
        """Retrieve a single incident by ID."""
        return self._store.get_incident(incident_id)

    def resolve_incident(self, incident_id: str) -> Incident | None:
        """Mark an incident as resolved."""
        incident = self._store.get_incident(incident_id)
        if incident is None:
            return None
        incident.status = IncidentStatus.RESOLVED
        logger.info("Incident %s resolved", incident_id)
        return incident

    def apply_patterns(self, incident: Incident, patterns: list[FailurePattern]) -> None:
        """Apply detected patterns to an incident."""
        incident_alert_ids = {a.alert_id for a in incident.alerts}

        for pattern in patterns:
            pattern_alert_ids = set(pattern.alert_ids)
            overlap = incident_alert_ids & pattern_alert_ids
            has_enough_overlap = len(overlap) >= 2 or (
                len(overlap) >= 1 and pattern.pattern_type == PatternType.CASCADE
            )
            if has_enough_overlap and pattern.pattern_type not in incident.patterns:
                incident.patterns.append(pattern.pattern_type)
                incident.timeline.append(
                    {
                        "timestamp": incident.updated_at.isoformat(),
                        "event": "pattern_detected",
                        "pattern": pattern.pattern_type.value,
                        "confidence": pattern.confidence,
                        "description": pattern.description,
                    }
                )

        self._update_root_cause_suggestion(incident)

    def _update_root_cause_suggestion(self, incident: Incident) -> None:
        """Refine root cause suggestion based on patterns."""
        parts: list[str] = []

        if incident.root_cause:
            parts.append(
                f"Primary suspect: {incident.root_cause.service} ({incident.root_cause.title})"
            )

        if PatternType.CASCADE in incident.patterns:
            parts.append("Cascade pattern detected -- check upstream dependencies first")

        if PatternType.PERIODIC in incident.patterns:
            parts.append(
                "Periodic recurrence detected -- likely a systemic "
                "issue (cron, resource leak, or capacity limit)"
            )

        if PatternType.BURST in incident.patterns:
            parts.append("Alert burst detected -- possible sudden failure or misconfiguration")

        if PatternType.CORRELATED in incident.patterns:
            parts.append("Correlated services -- investigate shared dependencies")

        if parts:
            incident.root_cause_suggestion = ". ".join(parts)

    def get_summary(self) -> dict[str, Any]:
        """Return a summary of all incidents."""
        all_incidents = self._store.incidents
        open_count = sum(1 for i in all_incidents if i.status != IncidentStatus.RESOLVED)
        severity_counts: dict[str, int] = {}
        for incident in all_incidents:
            sev = incident.severity.name
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "total_incidents": len(all_incidents),
            "open_incidents": open_count,
            "resolved_incidents": len(all_incidents) - open_count,
            "by_severity": severity_counts,
            "total_alerts": len(self._store.alerts),
        }

    def reconstruct_timeline(self, incident_id: str) -> list[dict[str, Any]]:
        """Reconstruct a detailed timeline for an incident."""
        incident = self._store.get_incident(incident_id)
        if incident is None:
            return []

        timeline: list[dict[str, Any]] = []

        sorted_alerts = sorted(incident.alerts, key=lambda a: a.timestamp)
        for alert in sorted_alerts:
            is_root = (
                incident.root_cause is not None and alert.alert_id == incident.root_cause.alert_id
            )
            timeline.append(
                {
                    "timestamp": alert.timestamp.isoformat(),
                    "type": "alert",
                    "service": alert.service,
                    "severity": alert.severity.name,
                    "title": alert.title,
                    "source": alert.source.value,
                    "is_root_cause": is_root,
                }
            )

        for entry in incident.timeline:
            if entry.get("event") == "pattern_detected":
                timeline.append(
                    {
                        "timestamp": entry["timestamp"],
                        "type": "pattern",
                        "pattern": entry["pattern"],
                        "confidence": entry.get("confidence", 0),
                        "description": entry.get("description", ""),
                    }
                )

        return sorted(timeline, key=lambda e: e["timestamp"])
