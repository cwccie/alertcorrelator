"""Core data models for the alert correlation engine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class Severity(Enum):
    """Alert severity levels, ordered from lowest to highest."""

    INFO = 1
    WARNING = 2
    ERROR = 3
    CRITICAL = 4

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value < other.value

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value <= other.value

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value > other.value

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value >= other.value


class AlertSource(Enum):
    """Supported alert sources."""

    PROMETHEUS = "prometheus"
    SPLUNK = "splunk"
    PAGERDUTY = "pagerduty"
    OTEL = "otel"
    MANUAL = "manual"


class IncidentStatus(Enum):
    """Incident lifecycle states."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"


class PatternType(Enum):
    """Recognized failure pattern types."""

    CASCADE = "cascade"
    PERIODIC = "periodic"
    CORRELATED = "correlated"
    BURST = "burst"


@dataclass
class Alert:
    """Normalized alert from any source."""

    alert_id: str
    source: AlertSource
    severity: Severity
    timestamp: datetime
    service: str
    title: str
    description: str = ""
    labels: dict[str, str] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    suppressed: bool = False

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = self._compute_fingerprint()

    def _compute_fingerprint(self) -> str:
        """Generate a stable fingerprint for deduplication."""
        key_parts = [
            self.source.value,
            self.service,
            self.title,
            json.dumps(self.labels, sort_keys=True),
        ]
        raw = "|".join(key_parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert to dictionary."""
        return {
            "alert_id": self.alert_id,
            "source": self.source.value,
            "severity": self.severity.name,
            "timestamp": self.timestamp.isoformat(),
            "service": self.service,
            "title": self.title,
            "description": self.description,
            "labels": self.labels,
            "fingerprint": self.fingerprint,
            "suppressed": self.suppressed,
        }


@dataclass
class Incident:
    """A group of correlated alerts forming a single incident."""

    incident_id: str
    status: IncidentStatus = IncidentStatus.OPEN
    alerts: list[Alert] = field(default_factory=list)
    root_cause: Alert | None = None
    root_cause_suggestion: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))
    patterns: list[PatternType] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)

    @property
    def severity(self) -> Severity:
        """Highest severity among all alerts in this incident."""
        if not self.alerts:
            return Severity.INFO
        return max(a.severity for a in self.alerts)

    @property
    def services_affected(self) -> list[str]:
        """Unique services affected by this incident."""
        return sorted({a.service for a in self.alerts})

    def add_alert(self, alert: Alert) -> None:
        """Add an alert to this incident and update timeline."""
        self.alerts.append(alert)
        self.updated_at = datetime.now(tz=UTC)
        self.timeline.append(
            {
                "timestamp": alert.timestamp.isoformat(),
                "event": "alert_added",
                "alert_id": alert.alert_id,
                "service": alert.service,
                "severity": alert.severity.name,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize incident to dictionary."""
        return {
            "incident_id": self.incident_id,
            "status": self.status.value,
            "severity": self.severity.name,
            "services_affected": self.services_affected,
            "alert_count": len(self.alerts),
            "alerts": [a.to_dict() for a in self.alerts],
            "root_cause": self.root_cause.to_dict() if self.root_cause else None,
            "root_cause_suggestion": self.root_cause_suggestion,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "patterns": [p.value for p in self.patterns],
            "timeline": self.timeline,
        }


@dataclass
class FailurePattern:
    """A detected failure pattern across alerts."""

    pattern_type: PatternType
    confidence: float
    alert_ids: list[str] = field(default_factory=list)
    description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize pattern to dictionary."""
        return {
            "pattern_type": self.pattern_type.value,
            "confidence": self.confidence,
            "alert_ids": self.alert_ids,
            "description": self.description,
            "metadata": self.metadata,
        }


@dataclass
class MaintenanceWindow:
    """A scheduled maintenance window for alert suppression."""

    window_id: str
    services: list[str]
    start: datetime
    end: datetime
    reason: str = ""

    def is_active(self, at: datetime | None = None) -> bool:
        """Check if this window is currently active."""
        check_time = at or datetime.now(tz=UTC)
        return self.start <= check_time <= self.end

    def covers_service(self, service: str) -> bool:
        """Check if a service is covered by this window."""
        return service in self.services or "*" in self.services
