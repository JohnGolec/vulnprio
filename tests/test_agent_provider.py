"""Choosing the agent's provider: the pipeline and the CLI with --provider ollama."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from tests.test_agent_eval import EvalModel, make_eval_dir
from tests.test_agent_report import KevAwareModel, run_scan
from tests.test_anthropic_client import FAKE_KEY
from tests.test_cli import ANSI_ESCAPE
from vulnprio.agent.evaluation import recording_path
from vulnprio.agent.ollama import OllamaAgentModel
from vulnprio.cli import app
from vulnprio.config import AgentConfig, OllamaConfig, Provider
from vulnprio.pipeline import ScanOptions
from vulnprio.report.model import ReportAgentSummary, report_exit_code

LOCAL = "gpt-oss:20b"
NOT_RUNNING = "cannot connect to Ollama at http://127.0.0.1:11434; start it with: ollama serve"


class LocalModel(KevAwareModel):
    model = LOCAL
    preflighted = False

    async def preflight(self) -> None:
        self.preflighted = True


def use_fake_ollama(monkeypatch: pytest.MonkeyPatch, model: Any) -> None:
    monkeypatch.setattr("vulnprio.agent.ollama.OllamaAgentModel", lambda *_a, **_k: model)


def ollama_not_running(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    def build(model: str, config: OllamaConfig) -> OllamaAgentModel:
        return OllamaAgentModel(model, config, transport=httpx.MockTransport(refuse))

    monkeypatch.setattr("vulnprio.agent.ollama.OllamaAgentModel", build)


def ollama_options(**kwargs: Any) -> ScanOptions:
    return ScanOptions(top=2, agent=True, provider=Provider.OLLAMA, agent_model=LOCAL, **kwargs)


# --- Pipeline -------------------------------------------------------------------------------


def test_ollama_agent_runs_without_an_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = LocalModel()
    use_fake_ollama(monkeypatch, model)
    report = run_scan(tmp_path, monkeypatch, ollama_options(), key=False)
    agent = report.summary.agent
    assert agent is not None
    assert (agent.ran, agent.model, agent.researched, agent.failed) == (True, LOCAL, 2, 0)
    assert model.preflighted
    assert model.closed
    assert all(f.exploit is not None for f in report.top_findings)
    # No key: explanations use template text, as before.
    assert {f.explanation.note for f in report.top_findings if f.explanation} == {
        "LLM API key is not set"
    }


def test_ollama_not_running_skips_the_agent_and_the_scan_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    ollama_not_running(monkeypatch)
    report = run_scan(tmp_path, monkeypatch, ollama_options(), key=False)
    note = f"model not ready: {NOT_RUNNING}"
    assert report.summary.agent == ReportAgentSummary(ran=False, note=note, max_steps=8)
    assert all(f.exploit is None for f in report.top_findings)
    assert f"Agent not run: {note}" in caplog.text
    assert report_exit_code(report) == 1  # log4j is in KEV, as without the agent


def test_ollama_without_a_model_skips_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    options = ScanOptions(top=2, agent=True, provider=Provider.OLLAMA)
    report = run_scan(tmp_path, monkeypatch, options, key=False)
    assert report.summary.agent is not None
    assert report.summary.agent.ran is False
    assert "--provider ollama needs a model" in report.summary.agent.note


def test_ollama_uses_its_own_timeout_and_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[AgentConfig] = []

    async def capture(*_args: Any, config: AgentConfig, **_kwargs: Any) -> Any:
        seen.append(config)
        raise RuntimeError("stop here")

    use_fake_ollama(monkeypatch, LocalModel())
    monkeypatch.setattr("vulnprio.agent.runner.research_findings", capture)
    run_scan(tmp_path / "a", monkeypatch, ollama_options(), key=False)
    run_scan(tmp_path / "b", monkeypatch, ScanOptions(top=2, agent=True))
    ollama, claude = seen
    assert (ollama.timeout_seconds, ollama.concurrency) == (600, 1)
    assert (claude.timeout_seconds, claude.concurrency) == (60, 3)


def test_info_line_when_explanations_still_go_to_claude(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="vulnprio")
    use_fake_ollama(monkeypatch, LocalModel())
    run_scan(tmp_path / "a", monkeypatch, ollama_options(), key=True)
    lines = [r for r in caplog.records if "explanations still go to Claude" in r.message]
    assert len(lines) == 1
    assert lines[0].levelno == logging.INFO

    caplog.clear()
    run_scan(tmp_path / "b", monkeypatch, ScanOptions(top=2, agent=True), key=True)
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    run_scan(tmp_path / "c", monkeypatch, ollama_options(), key=False)
    assert "explanations still go to Claude" not in caplog.text


def test_no_llm_still_turns_the_ollama_agent_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = LocalModel()
    use_fake_ollama(monkeypatch, model)
    report = run_scan(tmp_path, monkeypatch, ollama_options(use_llm=False), key=False)
    assert report.summary.agent is not None
    assert report.summary.agent.note == "--agent is ignored with --no-llm"
    assert not model.preflighted


# --- CLI ------------------------------------------------------------------------------------


def test_scan_help_lists_provider_and_model() -> None:
    result = CliRunner().invoke(app, ["scan", "--help"])
    plain = ANSI_ESCAPE.sub("", result.output)
    assert "--provider" in plain
    assert "--model" in plain
    assert "agent only" in plain


def test_scan_ollama_without_a_model_is_a_usage_error(tmp_path: Path) -> None:
    bom = tmp_path / "bom.json"
    bom.write_text("{}")
    result = CliRunner().invoke(app, ["scan", str(bom), "--agent", "--provider", "ollama"])
    assert result.exit_code == 2
    assert "--provider ollama needs a model" in result.output


def test_scan_bad_provider_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bom = tmp_path / "bom.json"
    bom.write_text("{}")
    monkeypatch.setenv("VULNPRIO_PROVIDER", "openai")
    result = CliRunner().invoke(app, ["scan", str(bom), "--agent"])
    assert result.exit_code == 2
    assert "VULNPRIO_PROVIDER must be one of" in result.output
    # Without --agent the provider is not used, so it is not checked.
    result = CliRunner().invoke(app, ["scan", str(bom), "--no-llm"])
    assert "VULNPRIO_PROVIDER" not in result.output


def test_eval_agent_ollama_without_a_model(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["eval-agent", "--cases", str(make_eval_dir(tmp_path)), "--provider", "ollama"]
    )
    assert result.exit_code == 2
    assert "--provider ollama needs a model" in result.output


def test_eval_agent_live_ollama_not_running_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ollama_not_running(monkeypatch)
    directory = make_eval_dir(tmp_path)
    args = ["eval-agent", "--cases", str(directory), "--live", "--provider", "ollama"]
    result = CliRunner().invoke(app, [*args, "--model", LOCAL])
    assert result.exit_code == 2
    assert f"Error: the model is not ready: {NOT_RUNNING}" in result.output
    assert not (directory / "recordings").exists()


def test_eval_agent_live_ollama_needs_no_key_and_records_by_model_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class LocalEvalModel(EvalModel):
        async def preflight(self) -> None:
            return None

        async def aclose(self) -> None:
            return None

    use_fake_ollama(monkeypatch, LocalEvalModel())
    monkeypatch.setenv("VULNPRIO_OLLAMA_MODEL", LOCAL)
    directory = make_eval_dir(tmp_path)
    result = CliRunner().invoke(
        app, ["eval-agent", "--cases", str(directory), "--live", "--provider", "ollama"]
    )
    assert result.exit_code == 0, result.output
    assert recording_path(directory, LOCAL).is_file()


def test_eval_agent_claude_live_still_needs_a_key(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["eval-agent", "--cases", str(make_eval_dir(tmp_path)), "--live"]
    )
    assert result.exit_code == 2
    assert "--live needs ANTHROPIC_API_KEY" in result.output


def test_eval_agent_claude_live_uses_the_model_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built: list[str] = []

    def build(_key: str, model: str, *_a: Any, **_k: Any) -> EvalModel:
        built.append(model)
        return EvalModel()

    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    monkeypatch.setenv("VULNPRIO_MODEL", "claude-from-env")
    monkeypatch.setattr("vulnprio.agent.claude.ClaudeAgentModel", build)
    directory = make_eval_dir(tmp_path)
    args = ["eval-agent", "--cases", str(directory), "--live", "--model", "claude-sonnet-5-5"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert built == ["claude-sonnet-5-5"]
    assert recording_path(directory, "claude-sonnet-5-5").is_file()
