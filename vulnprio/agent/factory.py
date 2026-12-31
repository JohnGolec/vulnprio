"""Build the agent model for the chosen provider.

The provider modules are imported here, when a model is built, so that the Claude path
still needs only the "agent" extra and tests can replace either class.
"""

from __future__ import annotations

from vulnprio.config import API_KEY_ENV_VAR, Config, Provider

from .protocol import AgentModelError, ClosableAgentModel


async def open_agent_model(
    provider: Provider, model: str, config: Config, *, api_key: str = ""
) -> ClosableAgentModel:
    """Return a ready model, or raise AgentModelError with a safe message.

    For Ollama this runs the preflight checks (server, model, tools, local only) once.
    Raises ImportError when the provider's packages are not installed.
    """
    if provider is Provider.OLLAMA:
        from vulnprio.agent.ollama import OllamaAgentModel

        ollama = OllamaAgentModel(model, config.ollama)
        try:
            await ollama.preflight()
        except BaseException:
            await ollama.aclose()
            raise
        return ollama
    from vulnprio.agent.claude import ClaudeAgentModel

    if not api_key:
        raise AgentModelError(f"{API_KEY_ENV_VAR} is not set")
    return ClaudeAgentModel(api_key, model, config.llm)
