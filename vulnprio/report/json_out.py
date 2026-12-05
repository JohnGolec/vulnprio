"""JSON report: the Report model serialized. Schema: docs/report.schema.json."""

from __future__ import annotations

import json
from typing import Any

from vulnprio.report.model import Report


def render_json(report: Report) -> str:
    return report.model_dump_json(indent=2) + "\n"


def json_schema() -> dict[str, Any]:
    schema = Report.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "vulnprio report"
    return schema


def json_schema_text() -> str:
    return json.dumps(json_schema(), indent=2, sort_keys=True) + "\n"
