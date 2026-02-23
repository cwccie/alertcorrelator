"""Tests for CLI commands."""

from __future__ import annotations

import json

from click.testing import CliRunner

from alertcorrelator.cli import cli


class TestCLI:
    def test_help(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "AlertCorrelator" in result.output

    def test_ingest_prometheus(self, tmp_path) -> None:
        payload = {
            "alerts": [
                {
                    "labels": {
                        "alertname": "TestAlert",
                        "severity": "warning",
                        "service": "api",
                    },
                    "annotations": {"summary": "Test"},
                    "startsAt": "2026-01-15T10:00:00Z",
                }
            ]
        }
        payload_file = tmp_path / "payload.json"
        payload_file.write_text(json.dumps(payload))
        store_file = tmp_path / "store.json"

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--store",
                str(store_file),
                "ingest",
                "prometheus",
                "-f",
                str(payload_file),
            ],
        )
        assert result.exit_code == 0
        assert "ingested" in result.output

    def test_correlate_empty(self, tmp_path) -> None:
        store_file = tmp_path / "store.json"
        runner = CliRunner()
        result = runner.invoke(cli, ["--store", str(store_file), "correlate"])
        assert result.exit_code == 0

    def test_incidents_empty(self, tmp_path) -> None:
        store_file = tmp_path / "store.json"
        runner = CliRunner()
        result = runner.invoke(cli, ["--store", str(store_file), "incidents"])
        assert result.exit_code == 0
        assert "total_incidents" in result.output

    def test_patterns_empty(self, tmp_path) -> None:
        store_file = tmp_path / "store.json"
        runner = CliRunner()
        result = runner.invoke(cli, ["--store", str(store_file), "patterns"])
        assert result.exit_code == 0

    def test_ingest_json_format(self, tmp_path) -> None:
        payload = {
            "alerts": [
                {
                    "labels": {
                        "alertname": "Test",
                        "severity": "error",
                        "service": "web",
                    },
                    "annotations": {},
                    "startsAt": "2026-01-15T10:00:00Z",
                }
            ]
        }
        payload_file = tmp_path / "payload.json"
        payload_file.write_text(json.dumps(payload))
        store_file = tmp_path / "store.json"

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "--store",
                str(store_file),
                "ingest",
                "prometheus",
                "-f",
                str(payload_file),
                "--format",
                "json",
            ],
        )
        assert result.exit_code == 0
        output = json.loads(result.output)
        assert output["ingested"] == 1
