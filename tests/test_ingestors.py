"""Tests for alert ingestors."""

from __future__ import annotations

import pytest

from alertcorrelator.ingestors import (
    OTelIngestor,
    PagerDutyIngestor,
    PrometheusIngestor,
    SplunkIngestor,
    get_ingestor,
)
from alertcorrelator.models import AlertSource, Severity


class TestPrometheusIngestor:
    def test_normalize_firing_alert(self) -> None:
        payload = {
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "HighErrorRate",
                        "severity": "critical",
                        "service": "api-gateway",
                        "instance": "api-gw-01",
                    },
                    "annotations": {
                        "summary": "Error rate is high",
                        "description": "Error rate above 5% for 10 minutes",
                    },
                    "startsAt": "2026-01-15T10:00:00Z",
                }
            ]
        }
        ingestor = PrometheusIngestor()
        alerts = ingestor.normalize(payload)
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.source == AlertSource.PROMETHEUS
        assert alert.severity == Severity.CRITICAL
        assert alert.service == "api-gateway"
        assert alert.title == "HighErrorRate"
        assert "Error rate above 5%" in alert.description

    def test_multiple_alerts(self) -> None:
        payload = {
            "alerts": [
                {
                    "labels": {"alertname": "A", "severity": "warning", "service": "svc-a"},
                    "annotations": {},
                    "startsAt": "2026-01-15T10:00:00Z",
                },
                {
                    "labels": {"alertname": "B", "severity": "error", "service": "svc-b"},
                    "annotations": {},
                    "startsAt": "2026-01-15T10:01:00Z",
                },
            ]
        }
        alerts = PrometheusIngestor().normalize(payload)
        assert len(alerts) == 2
        assert alerts[0].severity == Severity.WARNING
        assert alerts[1].severity == Severity.ERROR


class TestSplunkIngestor:
    def test_normalize(self) -> None:
        payload = {
            "result": {
                "severity": "high",
                "host": "web-server-01",
                "search_name": "High Error Rate",
                "message": "Error rate exceeded threshold",
                "_time": "2026-01-15T10:00:00+00:00",
            },
            "search_name": "High Error Rate",
        }
        alerts = SplunkIngestor().normalize(payload)
        assert len(alerts) == 1
        assert alerts[0].source == AlertSource.SPLUNK
        assert alerts[0].severity == Severity.ERROR
        assert alerts[0].service == "web-server-01"


class TestPagerDutyIngestor:
    def test_normalize(self) -> None:
        payload = {
            "event": {
                "event_type": "incident.triggered",
                "data": {
                    "id": "P123ABC",
                    "title": "CPU usage above 95%",
                    "urgency": "high",
                    "service": {"summary": "api-gateway"},
                    "created_at": "2026-01-15T10:00:00Z",
                    "body": {"details": "CPU has been above 95% for 10 minutes"},
                },
            }
        }
        alerts = PagerDutyIngestor().normalize(payload)
        assert len(alerts) == 1
        assert alerts[0].source == AlertSource.PAGERDUTY
        assert alerts[0].severity == Severity.CRITICAL
        assert alerts[0].service == "api-gateway"
        assert alerts[0].title == "CPU usage above 95%"


class TestOTelIngestor:
    def test_normalize(self) -> None:
        payload = {
            "resourceLogs": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "order-svc"}}
                        ]
                    },
                    "scopeLogs": [
                        {
                            "logRecords": [
                                {
                                    "timeUnixNano": "1705312800000000000",
                                    "severityNumber": 17,
                                    "severityText": "ERROR",
                                    "body": {"stringValue": "Connection pool exhausted"},
                                    "attributes": [
                                        {
                                            "key": "alert.name",
                                            "value": {"stringValue": "ConnPoolExhausted"},
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            ]
        }
        alerts = OTelIngestor().normalize(payload)
        assert len(alerts) == 1
        assert alerts[0].source == AlertSource.OTEL
        assert alerts[0].severity == Severity.ERROR
        assert alerts[0].service == "order-svc"
        assert alerts[0].title == "ConnPoolExhausted"

    def test_otel_severity_mapping(self) -> None:
        ingestor = OTelIngestor()
        assert ingestor._map_otel_severity(5) == Severity.INFO
        assert ingestor._map_otel_severity(13) == Severity.WARNING
        assert ingestor._map_otel_severity(17) == Severity.ERROR
        assert ingestor._map_otel_severity(21) == Severity.CRITICAL


class TestGetIngestor:
    def test_get_by_string(self) -> None:
        ingestor = get_ingestor("prometheus")
        assert isinstance(ingestor, PrometheusIngestor)

    def test_get_by_enum(self) -> None:
        ingestor = get_ingestor(AlertSource.SPLUNK)
        assert isinstance(ingestor, SplunkIngestor)

    def test_invalid_source(self) -> None:
        with pytest.raises(ValueError, match="No ingestor available"):
            get_ingestor("manual")
