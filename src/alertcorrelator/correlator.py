"""Core correlation engine.

Implements temporal, topological, and fingerprint-based correlation
to group related alerts into incidents.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from alertcorrelator.models import Alert, Incident
from alertcorrelator.store import AlertStore
from alertcorrelator.topology import ServiceTopology

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Groups alerts into incidents using multiple correlation strategies.

    Strategies applied in order:
    1. Fingerprint dedup -- exact-match alerts are merged
    2. Temporal correlation -- alerts within a time window are candidates
    3. Topological correlation -- related services strengthen correlation
    """

    def __init__(
        self,
        store: AlertStore,
        topology: ServiceTopology | None = None,
        time_window_seconds: float = 300.0,
        min_alerts_for_incident: int = 1,
    ) -> None:
        self._store = store
        self._topology = topology or ServiceTopology()
        self._time_window = timedelta(seconds=time_window_seconds)
        self._min_alerts = min_alerts_for_incident
        self._alert_to_incident: dict[str, str] = {}

    @property
    def time_window_seconds(self) -> float:
        """Current temporal correlation window in seconds."""
        return self._time_window.total_seconds()

    def correlate(self, alerts: list[Alert] | None = None) -> list[Incident]:
        """Run correlation on all alerts and produce incidents.

        Returns the list of new or updated incidents.
        """
        target_alerts = alerts if alerts is not None else self._store.alerts
        active_alerts = [a for a in target_alerts if not a.suppressed]

        if not active_alerts:
            return []

        sorted_alerts = sorted(active_alerts, key=lambda a: a.timestamp)
        new_incidents: list[Incident] = []

        for alert in sorted_alerts:
            if alert.alert_id in self._alert_to_incident:
                continue

            incident = self._find_matching_incident(alert)
            if incident is None:
                incident = self._create_incident(alert)
                self._store.add_incident(incident)
                new_incidents.append(incident)
            else:
                incident.add_alert(alert)

            self._alert_to_incident[alert.alert_id] = incident.incident_id

        for incident in new_incidents:
            self._assign_root_cause(incident)

        logger.info(
            "Correlation complete: %d new incidents from %d alerts",
            len(new_incidents),
            len(active_alerts),
        )
        return new_incidents

    def _find_matching_incident(self, alert: Alert) -> Incident | None:
        """Find an existing open incident this alert belongs to."""
        for incident in self._store.get_open_incidents():
            if self._matches_incident(alert, incident):
                return incident
        return None

    def _matches_incident(self, alert: Alert, incident: Incident) -> bool:
        """Determine if an alert belongs to an existing incident."""
        if not incident.alerts:
            return False

        latest_ts = max(a.timestamp for a in incident.alerts)
        earliest_ts = min(a.timestamp for a in incident.alerts)

        in_time_window = (
            abs(alert.timestamp - latest_ts) <= self._time_window
            or abs(alert.timestamp - earliest_ts) <= self._time_window
        )
        if not in_time_window:
            return False

        if any(a.fingerprint == alert.fingerprint for a in incident.alerts):
            return True

        if any(a.service == alert.service for a in incident.alerts):
            return True

        incident_services = {a.service for a in incident.alerts}
        return any(self._topology.are_related(alert.service, svc) for svc in incident_services)

    def _create_incident(self, alert: Alert) -> Incident:
        """Create a new incident from a seed alert."""
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        incident = Incident(
            incident_id=incident_id,
            created_at=alert.timestamp,
        )
        incident.add_alert(alert)
        return incident

    def _assign_root_cause(self, incident: Incident) -> None:
        """Assign root cause using topology analysis."""
        candidates = self._topology.find_root_cause_candidates(incident.alerts)
        if candidates:
            incident.root_cause = candidates[0]
            services = incident.services_affected
            if len(services) > 1:
                root_svc = incident.root_cause.service
                symptom_svcs = [s for s in services if s != root_svc]
                incident.root_cause_suggestion = (
                    f"Root cause likely in {root_svc}. "
                    f"Services {', '.join(symptom_svcs)} "
                    f"appear to be downstream symptoms."
                )
            else:
                incident.root_cause_suggestion = (
                    f"Single service affected: {incident.root_cause.service}"
                )

    def get_correlation_stats(self) -> dict[str, int]:
        """Return correlation statistics."""
        all_incidents = self._store.incidents
        return {
            "total_alerts": len(self._store.alerts),
            "suppressed_alerts": sum(1 for a in self._store.alerts if a.suppressed),
            "total_incidents": len(all_incidents),
            "open_incidents": len(self._store.get_open_incidents()),
            "correlated_alerts": len(self._alert_to_incident),
        }
