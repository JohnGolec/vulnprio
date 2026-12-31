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
from vulnprio.config import (
    API_KEY_ENV_VAR,
    Config,
    ConfigError,
    Provider,
    load_config,
    resolve_model,
    resolve_provider,
)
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
            "add an exploit-maturity label. Never changes tiers. Needs ANTHROPIC_API_KEY (or "
            '--provider ollama) and pip install "vulnprio\\[agent]".',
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
    provider: Annotated[
        Provider | None,
        typer.Option(
            "--provider",
            case_sensitive=False,
            help="Where the explanations and --agent run: anthropic (Claude) or ollama (a "
            "local model). Default: VULNPRIO_PROVIDER, else anthropic.",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Model for the explanations and --agent (default: VULNPRIO_MODEL for "
            "anthropic, VULNPRIO_OLLAMA_MODEL for ollama).",
        ),
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
) -> None:
    """Scan one SBOM or manifest and write a prioritized vulnerability report."""
    config = _start(verbose, config_path)
    if agent_max_steps is not None and not agent:
        log.warning("--agent-max-steps has no effect without --agent")
    if (provider is not None or model is not None) and no_llm:
        log.warning("--provider and --model have no effect with --no-llm")
    chosen, chosen_model = Provider.ANTHROPIC, None
    if not no_llm:  # the provider and model are only checked when a model will be used
        chosen, chosen_model = _agent_choice(provider, model)
    options = ScanOptions(
        top=top,
        use_llm=not no_llm,
        refresh=refresh,
        agent=agent,
        agent_max_steps=agent_max_steps,
        provider=chosen,
        model=chosen_model,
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
            help="Call the model (Claude needs ANTHROPIC_API_KEY; Ollama needs a running "
            "server), save its replies, then score them. The tools still use the recorded "
            "fixtures.",
        ),
    ] = False,
    provider: Annotated[
        Provider | None,
        typer.Option(
            "--provider",
            case_sensitive=False,
            help="Model provider (default: VULNPRIO_PROVIDER, else anthropic).",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Model to score (default: VULNPRIO_MODEL for anthropic, "
            "VULNPRIO_OLLAMA_MODEL for ollama).",
        ),
    ] = None,
    recording: Annotated[
        Path | None,
        typer.Option(
            "--recording",
            dir_okay=False,
            help="Recording to replay or write (default: <cases>/recordings/<model>.json).",
        ),
    ] = None,
    compare: Annotated[
        bool,
        typer.Option(
            "--compare",
            help="Replay every recording in <cases>/recordings, offline, and print one table "
            "with a row per model; also written to <cases>/results/comparison.md. Exits 2 "
            "when a recording is stale or invalid, otherwise 0, whatever the scores.",
        ),
    ] = False,
    hardware: Annotated[
        str | None,
        typer.Option(
            "--hardware",
            help="With --live: a description of this machine to store with the recording, "
            'for example "M3 Max, 64 GB". Not detected.',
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
    if compare:
        _compare(cases, config, live=live, recording=recording, provider=provider,
                 model=model, hardware=hardware)  # fmt: skip
    if hardware is not None and not live:
        typer.echo("Error: --hardware is only used with --live", err=True)
        raise typer.Exit(EXIT_ERROR)
    if hardware is not None and len(hardware.strip()) > MAX_HARDWARE_OPTION:
        typer.echo(f"Error: --hardware is limited to {MAX_HARDWARE_OPTION} characters", err=True)
        raise typer.Exit(EXIT_ERROR)
    chosen, model_name = _agent_choice(provider, model)
    try:
        from vulnprio.agent.evaluation import (
            EvalError,
            recording_path,
            replay_differences,
            results_path,
            run_eval,
            save_recording,
        )
        from vulnprio.agent.factory import open_agent_model
        from vulnprio.agent.protocol import AgentModelError, ClosableAgentModel
    except ImportError as exc:
        typer.echo(
            'Error: eval-agent needs extra packages: pip install "vulnprio[agent]"', err=True
        )
        raise typer.Exit(EXIT_ERROR) from exc

    api_key = ""
    if live and chosen is Provider.ANTHROPIC:
        api_key = os.environ.get(API_KEY_ENV_VAR, "").strip()
        if not api_key:
            typer.echo(f"Error: --live needs {API_KEY_ENV_VAR}", err=True)
            raise typer.Exit(EXIT_ERROR)

    async def run() -> tuple[Any, Any, list[str]]:
        live_model: ClosableAgentModel | None = None
        if live:
            try:
                live_model = await open_agent_model(chosen, model_name, config, api_key=api_key)
            except AgentModelError as exc:  # e.g. the Ollama preflight failed
                raise EvalError(f"the model is not ready: {exc}") from None
        try:
            report, new = await run_eval(
                cases,
                config,
                model_name=model_name,
                provider=chosen,
                live_model=live_model,
                recording_file=recording,
                hardware=hardware,
            )
        finally:
            if live_model is not None:
                await live_model.aclose()
        differences: list[str] = []
        if new is not None and not new.errors():  # a saved recording must replay the same
            differences = await replay_differences(cases, config, new, report)
        return report, new, differences

    try:
        report, new_recording, differences = asyncio.run(run())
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
    if differences:
        typer.echo(report.to_text(), nl=False)
        typer.echo(
            f"Error: the new recording does not replay to the same results "
            f"({len(differences)}; first: {differences[0]}), so it was not saved. "
            "Run --live again.",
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


MAX_HARDWARE_OPTION = 200


def _compare(
    cases: Path,
    config: Config,
    *,
    live: bool,
    recording: Path | None,
    provider: Provider | None,
    model: str | None,
    hardware: str | None,
) -> None:
    """eval-agent --compare. Always exits."""
    given = {
        "--live": live,
        "--recording": recording is not None,
        "--provider": provider is not None,
        "--model": model is not None,
        "--hardware": hardware is not None,
    }
    if clash := [name for name, used in given.items() if used]:
        typer.echo(f"Error: --compare cannot be combined with {', '.join(clash)}", err=True)
        raise typer.Exit(EXIT_ERROR)
    try:
        from vulnprio.agent.evaluation import COMPARISON_FILE, EvalError, compare_recordings
    except ImportError as exc:
        typer.echo(
            'Error: eval-agent needs extra packages: pip install "vulnprio[agent]"', err=True
        )
        raise typer.Exit(EXIT_ERROR) from exc
    try:
        comparison = asyncio.run(compare_recordings(cases, config))
    except EvalError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc
    text = comparison.to_markdown()
    target = cases / "results" / COMPARISON_FILE
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    except OSError as exc:
        typer.echo(f"Error: cannot write {target}: {exc.strerror or exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc
    log.info("Wrote the comparison to %s", target)
    typer.echo(text, nl=False)
    for error in comparison.errors:
        typer.echo(f"Error: {error}", err=True)
    raise typer.Exit(comparison.exit_code())


def _agent_choice(provider: Provider | None, model: str | None) -> tuple[Provider, str]:
    """The agent's provider and model from the options and the environment; exit 2 when
    they are invalid (for example ollama with no model)."""
    try:
        chosen = resolve_provider(provider)
        return chosen, resolve_model(chosen, model)
    except ConfigError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_ERROR) from exc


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
