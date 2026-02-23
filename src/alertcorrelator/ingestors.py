"""Alert ingestors for multiple monitoring sources.

Each ingestor normalizes source-specific alert formats into the common Alert schema.
These are mock/interface implementations suitable for testing and extension.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any, ClassVar

from alertcorrelator.models import Alert, AlertSource, Severity


class BaseIngestor(ABC):
    """Abstract base for all alert ingestors."""

    source: AlertSource

    @abstractmethod
    def normalize(self, raw_payload: dict[str, Any]) -> list[Alert]:
        """Normalize a raw alert payload into a list of Alert objects."""

    def _generate_id(self) -> str:
        """Generate a unique alert ID."""
        return f"{self.source.value}-{uuid.uuid4().hex[:12]}"


class PrometheusIngestor(BaseIngestor):
    """Ingest alerts from Prometheus AlertManager webhook payloads.

    Expected payload format (AlertManager v2):
    {
        "alerts": [
            {
                "status": "firing",
                "labels": {"alertname": "...", "severity": "...", ...},
                "annotations": {"summary": "...", "description": "..."},
                "startsAt": "2026-01-15T10:00:00Z",
                "endsAt": "0001-01-01T00:00:00Z"
            }
        ]
    }
    """

    source = AlertSource.PROMETHEUS

    _severity_map: ClassVar[dict[str, Severity]] = {
        "critical": Severity.CRITICAL,
        "error": Severity.ERROR,
        "warning": Severity.WARNING,
        "info": Severity.INFO,
    }

    def normalize(self, raw_payload: dict[str, Any]) -> list[Alert]:
        """Normalize Prometheus AlertManager webhook payload."""
        alerts: list[Alert] = []
        for entry in raw_payload.get("alerts", []):
            labels = entry.get("labels", {})
            annotations = entry.get("annotations", {})
            severity_str = labels.get("severity", "warning").lower()
            severity = self._severity_map.get(severity_str, Severity.WARNING)

            timestamp_str = entry.get("startsAt", "")
            timestamp = self._parse_timestamp(timestamp_str)

            alert = Alert(
                alert_id=self._generate_id(),
                source=self.source,
                severity=severity,
                timestamp=timestamp,
                service=labels.get("service", labels.get("job", "unknown")),
                title=labels.get("alertname", "unknown"),
                description=annotations.get("description", annotations.get("summary", "")),
                labels={k: v for k, v in labels.items() if k not in ("alertname", "severity")},
                raw=entry,
            )
            alerts.append(alert)
        return alerts

    @staticmethod
    def _parse_timestamp(ts: str) -> datetime:
        """Parse an ISO 8601 timestamp string."""
        if not ts:
            return datetime.now(tz=UTC)
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return datetime.now(tz=UTC)


class SplunkIngestor(BaseIngestor):
    """Ingest alerts from Splunk saved search / alert actions.

    Expected payload format:
    {
        "result": {
            "severity": "high",
            "host": "web-server-01",
            "search_name": "High Error Rate",
            "message": "Error rate exceeded threshold",
            "_time": "2026-01-15T10:00:00.000+00:00"
        },
        "search_name": "High Error Rate"
    }
    """

    source = AlertSource.SPLUNK

    _severity_map: ClassVar[dict[str, Severity]] = {
        "critical": Severity.CRITICAL,
        "high": Severity.ERROR,
        "medium": Severity.WARNING,
        "low": Severity.INFO,
        "info": Severity.INFO,
    }

    def normalize(self, raw_payload: dict[str, Any]) -> list[Alert]:
        """Normalize Splunk alert payload."""
        result = raw_payload.get("result", raw_payload)
        severity_str = result.get("severity", "medium").lower()
        severity = self._severity_map.get(severity_str, Severity.WARNING)

        timestamp_str = result.get("_time", "")
        timestamp = self._parse_timestamp(timestamp_str)

        search_name = raw_payload.get("search_name", result.get("search_name", "unknown"))
        host = result.get("host", "unknown")

        excluded = ("severity", "_time", "message", "search_name")
        labels = {k: str(v) for k, v in result.items() if k not in excluded}

        alert = Alert(
            alert_id=self._generate_id(),
            source=self.source,
            severity=severity,
            timestamp=timestamp,
            service=host,
            title=search_name,
            description=result.get("message", ""),
            labels=labels,
            raw=raw_payload,
        )
        return [alert]

    @staticmethod
    def _parse_timestamp(ts: str) -> datetime:
        """Parse Splunk timestamp format."""
        if not ts:
            return datetime.now(tz=UTC)
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return datetime.now(tz=UTC)


class PagerDutyIngestor(BaseIngestor):
    """Ingest alerts from PagerDuty webhook v3 events.

    Expected payload format:
    {
        "event": {
            "event_type": "incident.triggered",
            "data": {
                "id": "P123ABC",
                "title": "CPU usage above 95%",
                "urgency": "high",
                "service": {"summary": "api-gateway"},
                "created_at": "2026-01-15T10:00:00Z",
                "body": {"details": "..."}
            }
        }
    }
    """

    source = AlertSource.PAGERDUTY

    _urgency_map: ClassVar[dict[str, Severity]] = {
        "high": Severity.CRITICAL,
        "low": Severity.WARNING,
    }

    def normalize(self, raw_payload: dict[str, Any]) -> list[Alert]:
        """Normalize PagerDuty webhook payload."""
        event = raw_payload.get("event", {})
        data = event.get("data", {})
        urgency = data.get("urgency", "high").lower()
        severity = self._urgency_map.get(urgency, Severity.ERROR)

        timestamp_str = data.get("created_at", "")
        if not timestamp_str:
            timestamp = datetime.now(tz=UTC)
        else:
            try:
                timestamp = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            except ValueError:
                timestamp = datetime.now(tz=UTC)

        service_info = data.get("service", {})
        if isinstance(service_info, dict):
            service_name = service_info.get("summary", "unknown")
        else:
            service_name = str(service_info)

        body = data.get("body", {})
        description = body.get("details", "") if isinstance(body, dict) else str(body)

        labels: dict[str, str] = {}
        if data.get("id"):
            labels["pagerduty_id"] = str(data["id"])
        if event.get("event_type"):
            labels["event_type"] = event["event_type"]

        alert = Alert(
            alert_id=self._generate_id(),
            source=self.source,
            severity=severity,
            timestamp=timestamp,
            service=service_name,
            title=data.get("title", "PagerDuty Incident"),
            description=description,
            labels=labels,
            raw=raw_payload,
        )
        return [alert]


class OTelIngestor(BaseIngestor):
    """Ingest alerts from OpenTelemetry log/event records.

    Expected payload format (simplified OTLP):
    {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name",
                         "value": {"stringValue": "..."}}
                    ]
                },
                "scopeLogs": [{"logRecords": [...]}]
            }
        ]
    }
    """

    source = AlertSource.OTEL

    def normalize(self, raw_payload: dict[str, Any]) -> list[Alert]:
        """Normalize OpenTelemetry log payload."""
        alerts: list[Alert] = []
        for resource_log in raw_payload.get("resourceLogs", []):
            service_name = self._extract_service_name(resource_log)
            for scope_log in resource_log.get("scopeLogs", []):
                for record in scope_log.get("logRecords", []):
                    alert = self._parse_log_record(record, service_name, raw_payload)
                    alerts.append(alert)
        return alerts

    def _parse_log_record(
        self,
        record: dict[str, Any],
        service_name: str,
        raw_payload: dict[str, Any],
    ) -> Alert:
        """Parse a single OTel log record into an Alert."""
        severity_num = record.get("severityNumber", 0)
        severity = self._map_otel_severity(severity_num)

        time_nano = record.get("timeUnixNano", "0")
        try:
            timestamp = datetime.fromtimestamp(int(time_nano) / 1_000_000_000, tz=UTC)
        except (ValueError, OSError):
            timestamp = datetime.now(tz=UTC)

        body = record.get("body", {})
        body_text = body.get("stringValue", str(body)) if isinstance(body, dict) else str(body)

        labels = self._extract_attributes(record.get("attributes", []))

        sev_text = record.get("severityText", "UNKNOWN")
        title = labels.pop("alert.name", f"OTel-{sev_text}")

        return Alert(
            alert_id=self._generate_id(),
            source=self.source,
            severity=severity,
            timestamp=timestamp,
            service=service_name,
            title=title,
            description=body_text,
            labels=labels,
            raw=raw_payload,
        )

    @staticmethod
    def _extract_service_name(resource_log: dict[str, Any]) -> str:
        """Extract service.name from OTel resource attributes."""
        resource = resource_log.get("resource", {})
        for attr in resource.get("attributes", []):
            if attr.get("key") == "service.name":
                value = attr.get("value", {})
                if isinstance(value, dict):
                    return value.get("stringValue", "unknown")
                return str(value)
        return "unknown"

    @staticmethod
    def _extract_attributes(
        attributes: list[dict[str, Any]],
    ) -> dict[str, str]:
        """Convert OTel attribute arrays to flat dict."""
        result: dict[str, str] = {}
        for attr in attributes:
            key = attr.get("key", "")
            value = attr.get("value", {})
            if isinstance(value, dict):
                str_val = value.get(
                    "stringValue",
                    value.get("intValue", value.get("boolValue", "")),
                )
                result[key] = str(str_val)
            else:
                result[key] = str(value)
        return result

    @staticmethod
    def _map_otel_severity(severity_number: int) -> Severity:
        """Map OTel severity number (1-24) to our Severity enum.

        OTel: 1-4 TRACE, 5-8 DEBUG, 9-12 INFO, 13-16 WARN,
              17-20 ERROR, 21-24 FATAL.
        """
        if severity_number >= 21:
            return Severity.CRITICAL
        if severity_number >= 17:
            return Severity.ERROR
        if severity_number >= 13:
            return Severity.WARNING
        return Severity.INFO


def get_ingestor(source: str | AlertSource) -> BaseIngestor:
    """Factory function to get the appropriate ingestor."""
    if isinstance(source, str):
        source = AlertSource(source.lower())

    ingestor_map: dict[AlertSource, type[BaseIngestor]] = {
        AlertSource.PROMETHEUS: PrometheusIngestor,
        AlertSource.SPLUNK: SplunkIngestor,
        AlertSource.PAGERDUTY: PagerDutyIngestor,
        AlertSource.OTEL: OTelIngestor,
    }

    ingestor_cls = ingestor_map.get(source)
    if ingestor_cls is None:
        msg = f"No ingestor available for source: {source}"
        raise ValueError(msg)
    return ingestor_cls()
