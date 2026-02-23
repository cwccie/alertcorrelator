"""Command-line interface for alertcorrelator.

Provides commands for ingesting alerts, running correlation, viewing
incidents, and detecting patterns.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

import click

from alertcorrelator.correlator import CorrelationEngine
from alertcorrelator.dedup import DeduplicationEngine
from alertcorrelator.incidents import IncidentManager
from alertcorrelator.ingestors import get_ingestor
from alertcorrelator.models import AlertSource
from alertcorrelator.patterns import PatternDetector
from alertcorrelator.store import AlertStore
from alertcorrelator.topology import ServiceTopology

logger = logging.getLogger("alertcorrelator")

_INGEST_SOURCES = [s.value for s in AlertSource if s != AlertSource.MANUAL]


def _setup_logging(verbose: bool) -> None:
    """Configure logging based on verbosity."""
    if logger.handlers:
        return
    level = logging.DEBUG if verbose else logging.WARNING
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.setLevel(level)
    logger.addHandler(handler)


def _load_store(store_path: str) -> AlertStore:
    """Load alert store from disk."""
    store = AlertStore()
    if Path(store_path).exists():
        store.load(store_path)
    return store


def _load_topology(topo_path: str | None) -> ServiceTopology:
    """Load service topology from a JSON file."""
    if not topo_path or not Path(topo_path).exists():
        return ServiceTopology()
    with Path(topo_path).open() as f:
        data = json.load(f)
    return ServiceTopology.from_dict(data)


def _output(data: Any, fmt: str) -> None:
    """Write output in the requested format."""
    if fmt == "json":
        click.echo(json.dumps(data, indent=2, default=str))
    elif isinstance(data, dict):
        for key, value in data.items():
            click.echo(f"{key}: {value}")
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                click.echo("---")
                for key, value in item.items():
                    click.echo(f"  {key}: {value}")
            else:
                click.echo(str(item))
    else:
        click.echo(str(data))


@click.group()
@click.option("--store", default="alerts.json", help="Path to alert store file.")
@click.option("--topology", default=None, help="Path to service topology JSON.")
@click.option("-v", "--verbose", is_flag=True, help="Enable verbose logging.")
@click.pass_context
def cli(
    ctx: click.Context,
    store: str,
    topology: str | None,
    verbose: bool,
) -> None:
    """AlertCorrelator -- cross-domain event correlation engine."""
    _setup_logging(verbose)
    ctx.ensure_object(dict)
    ctx.obj["store_path"] = store
    ctx.obj["topology_path"] = topology


@cli.command()
@click.argument("source", type=click.Choice(_INGEST_SOURCES))
@click.option(
    "--file",
    "-f",
    "input_file",
    type=click.Path(exists=True),
    help="JSON file with alert payload.",
)
@click.option(
    "--stdin",
    "from_stdin",
    is_flag=True,
    help="Read alert payload from stdin.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "text"]),
    default="text",
)
@click.pass_context
def ingest(
    ctx: click.Context,
    source: str,
    input_file: str | None,
    from_stdin: bool,
    fmt: str,
) -> None:
    """Ingest alerts from a monitoring source."""
    store = _load_store(ctx.obj["store_path"])
    dedup = DeduplicationEngine(store)
    ingestor = get_ingestor(source)

    if input_file:
        with Path(input_file).open() as f:
            payload = json.load(f)
    elif from_stdin:
        payload = json.load(sys.stdin)
    else:
        click.echo("Provide --file or --stdin", err=True)
        ctx.exit(1)
        return

    raw_alerts = ingestor.normalize(payload)
    processed = [dedup.process(a) for a in raw_alerts]

    store.save(ctx.obj["store_path"])

    stats = dedup.get_dedup_stats()
    result = {
        "ingested": len(processed),
        "suppressed": sum(1 for a in processed if a.suppressed),
        "store_total": stats["total_alerts"],
        "unique_fingerprints": stats["unique_fingerprints"],
    }
    _output(result, fmt)


@cli.command()
@click.option(
    "--window",
    "-w",
    type=float,
    default=300.0,
    help="Time window in seconds.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "text"]),
    default="text",
)
@click.pass_context
def correlate(ctx: click.Context, window: float, fmt: str) -> None:
    """Run correlation engine on stored alerts."""
    store = _load_store(ctx.obj["store_path"])
    topology = _load_topology(ctx.obj.get("topology_path"))

    engine = CorrelationEngine(store, topology, time_window_seconds=window)
    new_incidents = engine.correlate()

    detector = PatternDetector(topology)
    patterns = detector.detect_all(store.alerts)

    manager = IncidentManager(store, topology)
    for incident in new_incidents:
        manager.apply_patterns(incident, patterns)

    store.save(ctx.obj["store_path"])

    stats = engine.get_correlation_stats()
    stats["new_incidents"] = len(new_incidents)
    stats["patterns_detected"] = len(patterns)
    _output(stats, fmt)


@cli.command()
@click.option(
    "--status",
    type=click.Choice(["all", "open", "resolved"]),
    default="all",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "text"]),
    default="text",
)
@click.option(
    "--id",
    "incident_id",
    default=None,
    help="Show a specific incident by ID.",
)
@click.pass_context
def incidents(
    ctx: click.Context,
    status: str,
    fmt: str,
    incident_id: str | None,
) -> None:
    """List incidents and their details."""
    store = _load_store(ctx.obj["store_path"])
    topology = _load_topology(ctx.obj.get("topology_path"))
    manager = IncidentManager(store, topology)

    if incident_id:
        incident = manager.get_incident(incident_id)
        if incident is None:
            click.echo(f"Incident {incident_id} not found", err=True)
            ctx.exit(1)
            return
        result = incident.to_dict()
        result["timeline_reconstructed"] = manager.reconstruct_timeline(incident_id)
    elif status == "open":
        result = [i.to_dict() for i in manager.get_open_incidents()]
    elif status == "resolved":
        result = [i.to_dict() for i in manager.get_all_incidents() if i.status.value == "resolved"]
    else:
        result = manager.get_summary()

    _output(result, fmt)


@cli.command()
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "text"]),
    default="text",
)
@click.pass_context
def patterns(ctx: click.Context, fmt: str) -> None:
    """Detect patterns in stored alerts."""
    store = _load_store(ctx.obj["store_path"])
    topology = _load_topology(ctx.obj.get("topology_path"))

    detector = PatternDetector(topology)
    detected = detector.detect_all(store.alerts)

    result = [p.to_dict() for p in detected]
    _output(result, fmt)
