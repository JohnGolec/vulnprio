"""HTTP API: POST an SBOM or manifest, get the JSON report back.

    vulnprio serve                      # needs: pip install "vulnprio[api]"
    curl --data-binary @sbom.cdx.json 'http://127.0.0.1:8000/scan?filename=sbom.cdx.json'

The request body is the file itself (no multipart form). ``filename`` helps detect the
format (requirements files are recognized by name) and is shown in the report. The
response is the same JSON report as ``vulnprio scan --format json``, and the
``X-Vulnprio-Exit-Code`` header carries the exit code the CLI would have used.

LLM explanations are off unless the request passes ``llm=true``, so a caller cannot spend
API credits by accident. The server has no authentication: it listens on localhost by
default and is meant for local or internal use behind your own access controls.
"""

from __future__ import annotations

import asyncio
import logging
from importlib.metadata import version as package_version
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query, Request, Response

from vulnprio.config import Config
from vulnprio.parsers import InputError, parse_text
from vulnprio.pipeline import ScanInput, ScanOptions, scan_input
from vulnprio.report.json_out import render_json
from vulnprio.report.model import report_exit_code

log = logging.getLogger(__name__)

MAX_CONCURRENT_SCANS = 4
_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$"

_REQUEST_BODY: dict[str, Any] = {
    "required": True,
    "description": "The SBOM or manifest file, sent as the raw request body.",
    "content": {
        "application/json": {"schema": {"type": "object"}},
        "text/plain": {"schema": {"type": "string"}},
    },
}


def create_app(config: Config) -> FastAPI:
    app = FastAPI(
        title="vulnprio",
        version=package_version("vulnprio"),
        summary="Rank SBOM vulnerabilities by real-world exploit risk.",
    )
    slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post(
        "/scan",
        response_class=Response,
        openapi_extra={"requestBody": _REQUEST_BODY},
        responses={
            200: {"description": "The JSON report", "content": {"application/json": {}}},
            413: {"description": "The upload is larger than the configured limit"},
            422: {"description": "The upload is not a supported SBOM or manifest"},
        },
    )
    async def scan(
        request: Request,
        filename: Annotated[
            str,
            Query(
                pattern=_FILENAME_PATTERN,
                description="Name of the uploaded file, e.g. requirements.txt or sbom.cdx.json",
            ),
        ] = "upload.json",
        top: Annotated[int, Query(ge=1, le=100, description="Findings to explain")] = 10,
        llm: Annotated[
            bool, Query(description="Explain the top findings with the LLM (costs API credits)")
        ] = False,
    ) -> Response:
        """Scan one uploaded SBOM or manifest and return the JSON report."""
        body = await _read_body(request, config.input.max_file_bytes)
        try:
            parsed = parse_text(_decode(body, filename), filename)
        except InputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        options = ScanOptions(top=top, use_llm=llm)
        async with slots:
            report = await scan_input(ScanInput(filename, parsed), config, options)
        return Response(
            content=render_json(report),
            media_type="application/json",
            headers={"X-Vulnprio-Exit-Code": str(report_exit_code(report))},
        )

    return app


async def _read_body(request: Request, max_bytes: int) -> bytes:
    """Read the body, refusing it as soon as it passes ``max_bytes``."""
    too_large = HTTPException(
        status_code=413, detail=f"The upload is larger than {max_bytes / (1024 * 1024):g} MB."
    )
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise too_large
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            raise too_large
        chunks.append(chunk)
    return b"".join(chunks)


def _decode(body: bytes, filename: str) -> str:
    if not body.strip():
        raise InputError(f"{filename} is empty.")
    if b"\x00" in body:
        raise InputError(f"{filename} looks like a binary file.")
    try:
        return body.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{filename} is not valid UTF-8 text.") from None
