# AlertCorrelator

Cross-domain event correlation engine for Prometheus, Splunk, PagerDuty, and OpenTelemetry.

Reduces alert fatigue by automatically grouping related alerts into incidents,
detecting failure patterns, and suggesting root causes using service topology analysis.

## Architecture

```
                         +------------------+
                         |   Alert Sources  |
                         +------------------+
                          |    |    |    |
              +-----------+    |    |    +-----------+
              |                |    |                |
        +-----v-----+  +------v--+ | +------v-----+ |
        | Prometheus |  | Splunk  | | | PagerDuty  | |
        | Ingestor   |  | Ingestor| | | Ingestor   | |
        +-----+------+  +----+---+ | +------+-----+ |
              |               |     |        |       |
              |          +----v---+ |        |       |
              |          | OTel   |-+        |       |
              |          |Ingestor|          |       |
              |          +----+---+          |       |
              |               |              |       |
              v               v              v       v
        +---------------------------------------------+
        |         Normalized Alert Schema              |
        |  (source, severity, timestamp, labels, ...)  |
        +---------------------+------------------------+
                              |
                    +---------v---------+
                    | Deduplication      |
                    | Engine             |
                    |  - Fingerprinting  |
                    |  - Suppression     |
                    |  - Escalation      |
                    +---------+---------+
                              |
                    +---------v---------+
                    |   Alert Store     |
                    +---------+---------+
                              |
              +---------------+----------------+
              |                                |
    +---------v----------+          +----------v---------+
    | Correlation Engine |          | Pattern Detector   |
    |  - Temporal        |          |  - Burst           |
    |  - Topological     |          |  - Cascade         |
    |  - Fingerprint     |          |  - Periodic        |
    +---------+----------+          |  - Correlated      |
              |                     +----------+---------+
              |                                |
              +---------------+----------------+
                              |
                    +---------v---------+
                    | Incident Manager  |
                    |  - Auto-grouping  |
                    |  - Root cause     |
                    |  - Timeline       |
                    +-------------------+
```

## Features

- **Multi-source ingestion** -- Normalize alerts from Prometheus AlertManager,
  Splunk, PagerDuty, and OpenTelemetry into a common schema with source,
  severity, timestamp, and labels.

- **Temporal correlation** -- Group alerts within configurable time windows.
  Detect bursts and cascading patterns across services.

- **Topological correlation** -- Model service dependencies as a directed graph
  (networkx). Link alerts across related services and identify root cause vs
  symptoms using blast-radius analysis.

- **Pattern detection** -- Recognize cascade failures, periodic recurrences,
  correlated multi-service events, and alert bursts using statistical analysis
  (numpy).

- **Deduplication** -- Fingerprint-based dedup with severity escalation on
  repeated alerts. Maintenance window support for alert suppression.

- **Incident creation** -- Auto-group correlated alerts into incidents with
  timeline reconstruction and root cause suggestions.

## Installation

```bash
pip install .
```

For development:

```bash
pip install -e ".[dev]"
```

## Usage

### CLI Commands

```bash
# Ingest alerts from Prometheus AlertManager
alertcorrelator ingest prometheus -f alerts.json

# Ingest from Splunk
alertcorrelator ingest splunk -f splunk-alert.json

# Ingest from stdin
cat pagerduty-webhook.json | alertcorrelator ingest pagerduty --stdin

# Run correlation with a 5-minute window
alertcorrelator correlate --window 300

# View incident summary
alertcorrelator incidents

# View open incidents as JSON
alertcorrelator incidents --status open --format json

# View a specific incident timeline
alertcorrelator incidents --id INC-A1B2C3D4 --format json

# Detect patterns in stored alerts
alertcorrelator patterns --format json
```

### Global Options

```bash
alertcorrelator --store /path/to/store.json --topology topology.json -v <command>
```

### Service Topology File

Define service dependencies in a JSON file:

```json
{
    "services": ["web-frontend", "api-gateway", "user-service", "database"],
    "dependencies": [
        {"dependent": "web-frontend", "dependency": "api-gateway"},
        {"dependent": "api-gateway", "dependency": "user-service"},
        {"dependent": "user-service", "dependency": "database"}
    ]
}
```

### Docker

```bash
# Build
docker build -t alertcorrelator .

# Run
docker run alertcorrelator correlate --help

# Docker Compose (correlator + store + API)
docker compose up
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest -v

# Lint
ruff check src/ tests/
ruff format --check src/ tests/
```

## License

MIT License. Copyright (c) 2026 Corey Wade.
