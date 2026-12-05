"""Command-line interface.

Exit codes:
    0  no tier-1 (Fix now) findings, and the tier-1 check was complete
    1  at least one tier-1 finding (use this to gate CI)
    2  usage or runtime error, or no tier-1 findings but OSV or KEV data was missing,
       so a "pass" cannot be trusted (the report is still written)
"""

from __future__ import annotations

import asyncio
import logging
from enum import StrEnum
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Annotated

import typer

from vulnprio.config import ConfigError, load_config
from vulnprio.parsers import InputError
from vulnprio.pipeline import ScanOptions
from vulnprio.pipeline import scan as run_scan
from vulnprio.report import RENDERERS, Report
from vulnprio.report.json_out import json_schema_text

EXIT_OK = 0
EXIT_TIER1_FOUND = 1
EXIT_ERROR = 2

log = logging.getLogger("vulnprio")

app = typer.Typer(
    name="vulnprio",
    help="Rank SBOM vulnerabilities by real-world exploit risk and explain the top findings.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # never dump locals (which could hold secrets) on a crash
)


class OutputFormat(StrEnum):
    md = "md"
    json = "json"
    html = "html"


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    # HTTP client libraries log every request at INFO/DEBUG; keep them quiet unless asked.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbose else logging.WARNING)
    # The Anthropic SDK's debug log includes full request bodies, so it stays at WARNING
    # even with --verbose: prompts are never logged.
    for sdk in ("anthropic", "httpx2"):
        logging.getLogger(sdk).setLevel(logging.WARNING)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vulnprio {package_version('vulnprio')}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = False,
) -> None:
    """VulnPrioritizer: which few vulnerabilities should be fixed first, and why."""


@app.command()
def scan(
    input_file: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
            help="CycloneDX JSON, SPDX JSON, requirements.txt or package-lock.json.",
        ),
    ],
    top: Annotated[
        int, typer.Option("--top", min=1, max=100, help="Findings to explain with the LLM.")
    ] = 10,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", case_sensitive=False, help="Report format.")
    ] = OutputFormat.md,
    out: Annotated[
        Path | None,
        typer.Option("--out", dir_okay=False, help="Write the report here (default: stdout)."),
    ] = None,
    no_llm: Annotated[
        bool, typer.Option("--no-llm", help="Skip the LLM; use template explanations.")
    ] = False,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", exists=True, dir_okay=False, help="Path to config.toml."),
    ] = None,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Ignore cached data and fetch fresh.")
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
) -> None:
    """Scan one SBOM or manifest and write a prioritized vulnerability report."""
    _setup_logging(verbose)
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc

    options = ScanOptions(top=top, use_llm=not no_llm, refresh=refresh)
    try:
        report = asyncio.run(run_scan(input_file, config, options))
    except InputError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc

    text = RENDERERS[output_format.value](report)
    if out is None:
        typer.echo(text, nl=False)
    else:
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            typer.echo(f"Error: cannot write {out}: {exc.strerror or exc}", err=True)
            raise typer.Exit(EXIT_ERROR) from exc
        log.info("Wrote %s report to %s", output_format.value, out)
    raise typer.Exit(exit_code(report))


@app.command()
def schema() -> None:
    """Print the JSON Schema of the --format json report."""
    typer.echo(json_schema_text(), nl=False)


def exit_code(report: Report) -> int:
    if report.tier1_count:
        log.info("%d tier-1 (Fix now) findings: exit code %d", report.tier1_count, EXIT_TIER1_FOUND)
        return EXIT_TIER1_FOUND
    if not report.summary.tier1_check_complete:
        log.warning("No tier-1 findings, but OSV or KEV data was missing: exit code %d", EXIT_ERROR)
        return EXIT_ERROR
    return EXIT_OK
