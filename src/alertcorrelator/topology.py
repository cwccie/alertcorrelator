"""Service dependency graph for topological alert correlation.

Uses networkx to model directed service dependencies and identify
root cause vs symptom relationships during incident analysis.
"""

from __future__ import annotations

import logging
from typing import Any

import networkx as nx

from alertcorrelator.models import Alert

logger = logging.getLogger(__name__)


class ServiceTopology:
    """Directed graph of service dependencies.

    Edges point from dependent -> dependency (A -> B means A depends on B).
    When B fails, A is likely a symptom.
    """

    def __init__(self) -> None:
        self._graph: nx.DiGraph = nx.DiGraph()

    @property
    def services(self) -> list[str]:
        """All registered services."""
        return sorted(self._graph.nodes())

    @property
    def edge_count(self) -> int:
        """Number of dependency edges."""
        return self._graph.number_of_edges()

    def add_service(self, name: str, metadata: dict[str, Any] | None = None) -> None:
        """Register a service node."""
        self._graph.add_node(name, **(metadata or {}))

    def add_dependency(self, dependent: str, dependency: str) -> None:
        """Declare that 'dependent' depends on 'dependency'.

        When dependency fails, dependent is likely affected.
        """
        for svc in (dependent, dependency):
            if svc not in self._graph:
                self._graph.add_node(svc)
        self._graph.add_edge(dependent, dependency)

    def get_dependencies(self, service: str) -> list[str]:
        """Get direct dependencies of a service (what it depends on)."""
        if service not in self._graph:
            return []
        return sorted(self._graph.successors(service))

    def get_dependents(self, service: str) -> list[str]:
        """Get services that directly depend on this service."""
        if service not in self._graph:
            return []
        return sorted(self._graph.predecessors(service))

    def get_transitive_dependents(self, service: str) -> list[str]:
        """Get all services that transitively depend on this service.

        If service X fails, all returned services are potentially affected.
        """
        if service not in self._graph:
            return []
        reverse_graph = self._graph.reverse()
        reachable = nx.descendants(reverse_graph, service)
        return sorted(reachable)

    def get_transitive_dependencies(self, service: str) -> list[str]:
        """Get all services that this service transitively depends on."""
        if service not in self._graph:
            return []
        reachable = nx.descendants(self._graph, service)
        return sorted(reachable)

    def are_related(self, service_a: str, service_b: str) -> bool:
        """Check if two services are related via any dependency path."""
        if service_a not in self._graph or service_b not in self._graph:
            return False
        undirected = self._graph.to_undirected()
        return nx.has_path(undirected, service_a, service_b)

    def find_root_cause_candidates(self, alerts: list[Alert]) -> list[Alert]:
        """Among a set of alerts, identify likely root cause(s).

        Strategy: alerts on services that are dependencies of other alerted
        services are more likely to be root causes. Services with the most
        dependents in the alert set are ranked highest.
        """
        if not alerts:
            return []

        alerted_services = {a.service for a in alerts}
        service_scores: dict[str, int] = {}

        for service in alerted_services:
            dependents_in_alert_set = alerted_services & set(
                self.get_transitive_dependents(service)
            )
            service_scores[service] = len(dependents_in_alert_set)

        if not service_scores or max(service_scores.values()) == 0:
            return sorted(alerts, key=lambda a: a.severity, reverse=True)[:1]

        max_score = max(service_scores.values())
        root_services = {s for s, score in service_scores.items() if score == max_score}

        root_alerts = [a for a in alerts if a.service in root_services]
        return sorted(root_alerts, key=lambda a: a.severity, reverse=True)

    def get_blast_radius(self, service: str) -> dict[str, Any]:
        """Calculate the blast radius if a service fails."""
        direct_deps = self.get_dependents(service)
        transitive_deps = self.get_transitive_dependents(service)
        return {
            "service": service,
            "direct_dependents": direct_deps,
            "transitive_dependents": transitive_deps,
            "total_affected": len(transitive_deps),
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the topology to a dictionary."""
        return {
            "services": self.services,
            "dependencies": [{"dependent": u, "dependency": v} for u, v in self._graph.edges()],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceTopology:
        """Deserialize a topology from a dictionary."""
        topo = cls()
        for svc in data.get("services", []):
            topo.add_service(svc)
        for edge in data.get("dependencies", []):
            topo.add_dependency(edge["dependent"], edge["dependency"])
        return topo
