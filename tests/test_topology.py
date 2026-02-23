"""Tests for service topology graph."""

from __future__ import annotations

from datetime import UTC, datetime

from alertcorrelator.models import Alert, AlertSource, Severity
from alertcorrelator.topology import ServiceTopology


class TestServiceTopology:
    def test_add_dependency(self, sample_topology: ServiceTopology) -> None:
        deps = sample_topology.get_dependencies("user-service")
        assert "database" in deps
        deps2 = sample_topology.get_dependencies("web-frontend")
        assert "api-gateway" in deps2

    def test_get_dependents(self, sample_topology: ServiceTopology) -> None:
        db_dependents = sample_topology.get_dependents("database")
        assert "user-service" in db_dependents
        assert "order-service" in db_dependents

    def test_transitive_dependents(self, sample_topology: ServiceTopology) -> None:
        db_trans = sample_topology.get_transitive_dependents("database")
        assert "user-service" in db_trans
        assert "order-service" in db_trans
        assert "api-gateway" in db_trans
        assert "web-frontend" in db_trans

    def test_are_related(self, sample_topology: ServiceTopology) -> None:
        assert sample_topology.are_related("web-frontend", "database")
        assert sample_topology.are_related("database", "web-frontend")

    def test_unrelated_services(self, sample_topology: ServiceTopology) -> None:
        sample_topology.add_service("isolated-svc")
        assert not sample_topology.are_related("isolated-svc", "database")

    def test_find_root_cause_candidates(self, sample_topology: ServiceTopology) -> None:
        ts = datetime(2026, 1, 15, tzinfo=UTC)
        alerts = [
            Alert(
                alert_id="a1",
                source=AlertSource.PROMETHEUS,
                severity=Severity.CRITICAL,
                timestamp=ts,
                service="database",
                title="DBDown",
            ),
            Alert(
                alert_id="a2",
                source=AlertSource.PROMETHEUS,
                severity=Severity.ERROR,
                timestamp=ts,
                service="user-service",
                title="Timeout",
            ),
            Alert(
                alert_id="a3",
                source=AlertSource.PROMETHEUS,
                severity=Severity.ERROR,
                timestamp=ts,
                service="api-gateway",
                title="502",
            ),
        ]
        candidates = sample_topology.find_root_cause_candidates(alerts)
        assert len(candidates) >= 1
        assert candidates[0].service == "database"

    def test_blast_radius(self, sample_topology: ServiceTopology) -> None:
        radius = sample_topology.get_blast_radius("database")
        assert radius["total_affected"] == 4
        assert "web-frontend" in radius["transitive_dependents"]

    def test_serialize_deserialize(self, sample_topology: ServiceTopology) -> None:
        data = sample_topology.to_dict()
        restored = ServiceTopology.from_dict(data)
        assert sorted(restored.services) == sorted(sample_topology.services)
        assert restored.edge_count == sample_topology.edge_count
