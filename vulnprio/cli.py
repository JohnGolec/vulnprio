"""Command-line interface.

Exit codes:
    0  no tier-1 (Fix now) findings, and the tier-1 check was complete
    1  at least one tier-1 finding (use this to gate CI); with --diff, at least one
       tier-1 finding that the baseline does not have
    2  usage or runtime error, or no tier-1 findings but OSV or KEV data was missing,
       so a "pass" cannot be trusted (the report is still written)
"""

from __future__ import annotations

import asyncio
import logging
import os
from enum import StrEnum
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Annotated, Any

import typer

from vulnprio import envfile
from vulnprio.config import API_KEY_ENV_VAR, Config, ConfigError, load_config, model_id
from vulnprio.parsers import InputError
from vulnprio.pipeline import ScanOptions
from vulnprio.pipeline import scan as run_scan
from vulnprio.report import RENDERERS, Report
from vulnprio.report.json_out import json_schema_text
from vulnprio.report.model import report_exit_code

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
    # The Anthropic SDK's and LangChain's debug logs include full request bodies, so they
    # stay at WARNING even with --verbose: prompts are never logged.
    for sdk in ("anthropic", "httpx2", "langchain", "langchain_core", "langchain_anthropic",
                "langgraph", "langsmith"):  # fmt: skip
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
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--diff",
            exists=True,
            dir_okay=False,
            readable=True,
            metavar="BASELINE",
            help="Report only vulnerabilities that are not in this baseline SBOM or manifest.",
        ),
    ] = None,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Ignore cached data and fetch fresh.")
    ] = False,
    agent: Annotated[
        bool,
        typer.Option(
            "--agent",
            help="Research public exploit evidence for the top findings with an AI agent and "
            "add an exploit-maturity label. Never changes tiers. Needs ANTHROPIC_API_KEY and "
            'pip install "vulnprio\\[agent]".',
        ),
    ] = False,
    agent_max_steps: Annotated[
        int | None,
        typer.Option(
            "--agent-max-steps",
            min=1,
            max=50,
            help="Tool calls allowed per finding with --agent (default: \\[agent] max_steps, 8).",
        ),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
) -> None:
    """Scan one SBOM or manifest and write a prioritized vulnerability report."""
    config = _start(verbose, config_path)
    if agent_max_steps is not None and not agent:
        log.warning("--agent-max-steps has no effect without --agent")
    options = ScanOptions(
        top=top,
        use_llm=not no_llm,
        refresh=refresh,
        agent=agent,
        agent_max_steps=agent_max_steps,
    )
    try:
        report = asyncio.run(run_scan(input_file, config, options, baseline=baseline))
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
def serve(
    host: Annotated[str, typer.Option(help="Interface to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535, help="Port to listen on.")] = 8000,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", exists=True, dir_okay=False, help="Path to config.toml."),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
) -> None:
    """Serve the scan as an HTTP API (POST an SBOM to /scan, get the JSON report).

    Needs the optional dependencies: pip install "vulnprio\\[api]".
    """
    config = _start(verbose, config_path)
    try:
        import uvicorn

        from vulnprio.api import create_app
    except ImportError as exc:
        typer.echo('Error: the API needs extra packages: pip install "vulnprio[api]"', err=True)
        raise typer.Exit(EXIT_ERROR) from exc
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Listening on %s: the API has no authentication", host)
    uvicorn.run(create_app(config), host=host, port=port, log_level="info", server_header=False)


@app.command("eval-agent")
def eval_agent(
    cases: Annotated[
        Path,
        typer.Option(
            "--cases",
            file_okay=False,
            help="Directory holding cases.json, fixtures/ and recordings/.",
        ),
    ] = Path("evals/agent"),
    live: Annotated[
        bool,
        typer.Option(
            "--live",
            help="Call the model (needs ANTHROPIC_API_KEY), save its replies, then score them. "
            "The tools still use the recorded fixtures.",
        ),
    ] = False,
    recording: Annotated[
        Path | None,
        typer.Option(
            "--recording",
            dir_okay=False,
            help="Recording to replay or write (default: <cases>/recordings/<model>.json).",
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", exists=True, dir_okay=False, help="Path to config.toml."),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
) -> None:
    """Score the exploit-research agent on fixed cases with known exploit status.

    Offline by default: recorded tool responses and recorded model replies. Exits 1 when
    precision for "exploit found" is below \\[agent] eval_min_precision, 2 on errors.
    Needs the optional dependencies: pip install "vulnprio\\[agent]".
    """
    config = _start(verbose, config_path)
    try:
        from vulnprio.agent.claude import ClaudeAgentModel
        from vulnprio.agent.evaluation import (
            EvalError,
            recording_path,
            results_path,
            run_eval,
            save_recording,
        )
    except ImportError as exc:
        typer.echo(
            'Error: eval-agent needs extra packages: pip install "vulnprio[agent]"', err=True
        )
        raise typer.Exit(EXIT_ERROR) from exc

    model_name = model_id()
    live_model: ClaudeAgentModel | None = None
    if live:
        api_key = os.environ.get(API_KEY_ENV_VAR, "").strip()
        if not api_key:
            typer.echo(f"Error: --live needs {API_KEY_ENV_VAR}", err=True)
            raise typer.Exit(EXIT_ERROR)
        live_model = ClaudeAgentModel(api_key, model_name, config.llm)

    async def run() -> tuple[Any, Any]:
        try:
            return await run_eval(
                cases,
                config,
                model_name=model_name,
                live_model=live_model,
                recording_file=recording,
            )
        finally:
            if live_model is not None:
                await live_model.aclose()

    try:
        report, new_recording = asyncio.run(run())
    except EvalError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc
    if new_recording is not None and (failed := new_recording.errors()):
        typer.echo(report.to_text(), nl=False)
        typer.echo(
            f"Error: {len(failed)} model call(s) failed, so the recording was not saved "
            f"(first: {failed[0]}). Fix the cause and run --live again.",
            err=True,
        )
        raise typer.Exit(EXIT_ERROR)
    if new_recording is not None:
        target = recording or recording_path(cases, model_name)
        save_recording(new_recording, target)
        results = results_path(cases, model_name)
        results.parent.mkdir(parents=True, exist_ok=True)
        results.write_text(report.to_markdown(), encoding="utf-8")
        log.info("Saved the recording to %s and the results to %s", target, results)
    typer.echo(report.to_text(), nl=False)
    raise typer.Exit(report.exit_code())


@app.command()
def schema() -> None:
    """Print the JSON Schema of the --format json report."""
    typer.echo(json_schema_text(), nl=False)


def _start(verbose: bool, config_path: Path | None) -> Config:
    """Shared command setup: logging, the .env file, and the config."""
    _setup_logging(verbose)
    envfile.load_env_file(envfile.DEFAULT_ENV_FILE)
    try:
        return load_config(config_path)
    except ConfigError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc


def exit_code(report: Report) -> int:
    code = report_exit_code(report)
    if code == EXIT_TIER1_FOUND:
        new = "new " if report.summary.diff is not None else ""
        log.info("%d %stier-1 (Fix now) findings: exit code %d", report.tier1_count, new, code)
    elif code == EXIT_ERROR:
        log.warning("No tier-1 findings, but OSV or KEV data was missing: exit code %d", code)
    return code
