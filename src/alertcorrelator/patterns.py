"""Pattern detection for alert streams.

Recognizes known failure patterns: cascades, periodic recurrences,
correlated multi-service failures, and alert bursts.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import timedelta

import numpy as np

from alertcorrelator.models import Alert, FailurePattern, PatternType
from alertcorrelator.topology import ServiceTopology

logger = logging.getLogger(__name__)


class PatternDetector:
    """Detect failure patterns in alert streams."""

    def __init__(
        self,
        topology: ServiceTopology | None = None,
        burst_threshold: int = 5,
        burst_window_seconds: float = 60.0,
        periodicity_min_occurrences: int = 3,
        periodicity_tolerance: float = 0.2,
    ) -> None:
        self._topology = topology or ServiceTopology()
        self._burst_threshold = burst_threshold
        self._burst_window = timedelta(seconds=burst_window_seconds)
        self._periodicity_min = periodicity_min_occurrences
        self._periodicity_tolerance = periodicity_tolerance

    def detect_all(self, alerts: list[Alert]) -> list[FailurePattern]:
        """Run all pattern detectors and return discovered patterns."""
        if not alerts:
            return []

        sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)
        patterns: list[FailurePattern] = []

        patterns.extend(self.detect_bursts(sorted_alerts))
        patterns.extend(self.detect_cascades(sorted_alerts))
        patterns.extend(self.detect_periodic(sorted_alerts))
        patterns.extend(self.detect_correlated(sorted_alerts))

        logger.info("Detected %d patterns from %d alerts", len(patterns), len(alerts))
        return patterns

    def detect_bursts(self, alerts: list[Alert]) -> list[FailurePattern]:
        """Detect alert bursts -- many alerts in a short window."""
        if len(alerts) < self._burst_threshold:
            return []

        patterns: list[FailurePattern] = []
        window_start = 0

        for window_end in range(len(alerts)):
            while (
                alerts[window_end].timestamp - alerts[window_start].timestamp > self._burst_window
            ):
                window_start += 1

            window_size = window_end - window_start + 1
            if window_size >= self._burst_threshold:
                burst_alerts = alerts[window_start : window_end + 1]
                services = {a.service for a in burst_alerts}

                if not self._is_duplicate_burst(patterns, burst_alerts):
                    patterns.append(
                        FailurePattern(
                            pattern_type=PatternType.BURST,
                            confidence=min(1.0, window_size / (self._burst_threshold * 2)),
                            alert_ids=[a.alert_id for a in burst_alerts],
                            description=(
                                f"Burst of {window_size} alerts in "
                                f"{self._burst_window.total_seconds():.0f}s "
                                f"across {len(services)} service(s)"
                            ),
                            metadata={
                                "window_size": window_size,
                                "services": sorted(services),
                                "start": burst_alerts[0].timestamp.isoformat(),
                                "end": burst_alerts[-1].timestamp.isoformat(),
                            },
                        )
                    )

        return patterns

    def detect_cascades(self, alerts: list[Alert]) -> list[FailurePattern]:
        """Detect cascade patterns using service topology.

        A cascade is when an upstream failure triggers downstream alerts
        in dependency order.
        """
        if len(alerts) < 2:
            return []

        patterns: list[FailurePattern] = []
        seen_services: set[str] = set()
        cascade_chains: list[list[Alert]] = []

        for alert in alerts:
            if alert.service in seen_services:
                continue

            dependents = set(self._topology.get_transitive_dependents(alert.service))
            if not dependents:
                seen_services.add(alert.service)
                continue

            cascade = [alert]
            for later_alert in alerts:
                if later_alert.alert_id == alert.alert_id:
                    continue
                if later_alert.service in dependents and later_alert.service not in seen_services:
                    cascade.append(later_alert)
                    seen_services.add(later_alert.service)

            if len(cascade) >= 2:
                cascade_chains.append(cascade)

            seen_services.add(alert.service)

        for chain in cascade_chains:
            services = [a.service for a in chain]
            patterns.append(
                FailurePattern(
                    pattern_type=PatternType.CASCADE,
                    confidence=min(1.0, len(chain) / 5.0),
                    alert_ids=[a.alert_id for a in chain],
                    description=(
                        f"Cascade from {services[0]} affecting "
                        f"{len(services) - 1} downstream service(s): "
                        f"{', '.join(services[1:])}"
                    ),
                    metadata={
                        "root_service": services[0],
                        "affected_services": services[1:],
                        "chain_length": len(chain),
                    },
                )
            )

        return patterns

    def detect_periodic(self, alerts: list[Alert]) -> list[FailurePattern]:
        """Detect periodic/recurring alert patterns.

        Groups alerts by fingerprint and checks for regular intervals.
        """
        if len(alerts) < self._periodicity_min:
            return []

        patterns: list[FailurePattern] = []
        by_fingerprint: dict[str, list[Alert]] = {}
        for alert in alerts:
            by_fingerprint.setdefault(alert.fingerprint, []).append(alert)

        for fingerprint, group in by_fingerprint.items():
            if len(group) < self._periodicity_min:
                continue

            sorted_group = sorted(group, key=lambda a: a.timestamp)
            intervals = [
                (sorted_group[i + 1].timestamp - sorted_group[i].timestamp).total_seconds()
                for i in range(len(sorted_group) - 1)
            ]

            if not intervals:
                continue

            intervals_arr = np.array(intervals)
            mean_interval = float(np.mean(intervals_arr))
            std_interval = float(np.std(intervals_arr))

            if mean_interval > 0 and std_interval / mean_interval <= self._periodicity_tolerance:
                patterns.append(
                    FailurePattern(
                        pattern_type=PatternType.PERIODIC,
                        confidence=max(0.5, 1.0 - std_interval / mean_interval),
                        alert_ids=[a.alert_id for a in sorted_group],
                        description=(
                            f"Periodic pattern: '{sorted_group[0].title}' on "
                            f"{sorted_group[0].service} every "
                            f"{mean_interval:.0f}s (+/- {std_interval:.0f}s), "
                            f"{len(sorted_group)} occurrences"
                        ),
                        metadata={
                            "fingerprint": fingerprint,
                            "mean_interval_seconds": mean_interval,
                            "std_interval_seconds": std_interval,
                            "occurrences": len(sorted_group),
                        },
                    )
                )

        return patterns

    def detect_correlated(self, alerts: list[Alert]) -> list[FailurePattern]:
        """Detect correlated multi-service failures.

        Services that consistently alert together (co-occurrence) indicate
        a shared underlying issue.
        """
        if len(alerts) < 2:
            return []

        time_buckets: dict[int, list[Alert]] = {}
        bucket_size = 120
        for alert in alerts:
            bucket = int(alert.timestamp.timestamp()) // bucket_size
            time_buckets.setdefault(bucket, []).append(alert)

        co_occurrences: Counter[tuple[str, str]] = Counter()
        service_counts: Counter[str] = Counter()

        for bucket_alerts in time_buckets.values():
            services_in_bucket = sorted({a.service for a in bucket_alerts})
            for svc in services_in_bucket:
                service_counts[svc] += 1
            for i, svc_a in enumerate(services_in_bucket):
                for svc_b in services_in_bucket[i + 1 :]:
                    co_occurrences[(svc_a, svc_b)] += 1

        patterns: list[FailurePattern] = []
        for (svc_a, svc_b), count in co_occurrences.items():
            min_individual = min(service_counts[svc_a], service_counts[svc_b])
            if min_individual < 2:
                continue

            correlation_ratio = count / min_individual
            if correlation_ratio >= 0.5:
                related_alerts = [a for a in alerts if a.service in (svc_a, svc_b)]
                patterns.append(
                    FailurePattern(
                        pattern_type=PatternType.CORRELATED,
                        confidence=min(1.0, correlation_ratio),
                        alert_ids=[a.alert_id for a in related_alerts],
                        description=(
                            f"Correlated failures between {svc_a} and {svc_b}: "
                            f"co-occurred in {count}/{min_individual} time windows "
                            f"({correlation_ratio:.0%} correlation)"
                        ),
                        metadata={
                            "service_a": svc_a,
                            "service_b": svc_b,
                            "co_occurrence_count": count,
                            "correlation_ratio": correlation_ratio,
                        },
                    )
                )

        return patterns

    @staticmethod
    def _is_duplicate_burst(existing: list[FailurePattern], new_alerts: list[Alert]) -> bool:
        """Check if a burst substantially overlaps with an already detected one."""
        new_ids = {a.alert_id for a in new_alerts}
        for pattern in existing:
            existing_ids = set(pattern.alert_ids)
            overlap = len(new_ids & existing_ids)
            if overlap > len(new_ids) * 0.7:
                return True
        return False
