"""Message text shared by every model implementation, so all models see the same input."""

from __future__ import annotations

import json

from .protocol import AgentView


def research_request(view: AgentView) -> str:
    """The first user message: the request and the finding as JSON."""
    return "Research public exploit evidence for this finding.\n\n" + json.dumps(
        {"finding": view.finding}, indent=2, ensure_ascii=False
    )
