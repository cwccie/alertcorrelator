"""Shared test fixtures for alertcorrelator tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from alertcorrelator.models import Alert, AlertSource, Severity
from alertcorrelator.store import AlertStore
from alertcorrelator.topology import ServiceTopology


@pytest.fixture
def base_time() -> datetime:
    """A fixed base timestamp for test reproducibility."""
    return datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)


@pytest.fixture
def sample_alert(base_time: datetime) -> Alert:
    """A single sample alert."""
    return Alert(
        alert_id="test-001",
        source=AlertSource.PROMETHEUS,
        severity=Severity.ERROR,
        timestamp=base_time,
        service="api-gateway",
        title="HighErrorRate",
        description="Error rate above 5%",
        labels={"instance": "api-gw-01", "job": "api"},
    )


@pytest.fixture
def alert_factory(base_time: datetime):
    """Factory to create alerts with incrementing IDs and timestamps."""
    _counter = 0

    def _make(
        service: str = "api-gateway",
        title: str = "TestAlert",
        severity: Severity = Severity.ERROR,
        source: AlertSource = AlertSource.PROMETHEUS,
        offset_seconds: int = 0,
        labels: dict | None = None,
    ) -> Alert:
        nonlocal _counter
        _counter += 1
        return Alert(
            alert_id=f"test-{_counter:04d}",
            source=source,
            severity=severity,
            timestamp=base_time + timedelta(seconds=offset_seconds),
            service=service,
            title=title,
            description=f"Test alert {_counter}",
            labels=labels or {},
        )

    return _make


@pytest.fixture
def empty_store() -> AlertStore:
    """An empty alert store."""
    return AlertStore()


@pytest.fixture
def sample_topology() -> ServiceTopology:
    """A sample service dependency topology.

    web-frontend -> api-gateway -> user-service -> database
                                -> order-service -> database
                                                 -> payment-service
    """
    topo = ServiceTopology()
    topo.add_dependency("web-frontend", "api-gateway")
    topo.add_dependency("api-gateway", "user-service")
    topo.add_dependency("api-gateway", "order-service")
    topo.add_dependency("user-service", "database")
    topo.add_dependency("order-service", "database")
    topo.add_dependency("order-service", "payment-service")
    return topo
