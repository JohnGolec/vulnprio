"""On-disk JSON cache with a time-to-live.

One file per entry: ``<dir>/<namespace>/<sha256(key)>.json``, holding the key, the
time it was stored and the value. Keys are hashed, so no key can escape the cache
directory. Values are plain JSON (never pickle), and a corrupt or tampered entry is
treated as a miss. Callers still validate values, since the cache is as untrusted as
the API it stores.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MAX_ENTRY_BYTES = 64 * 1024 * 1024
_NAMESPACE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_CLOCK_SKEW_SECONDS = 300


@dataclass(frozen=True)
class CacheEntry:
    value: Any
    stored_at: float

    @property
    def stored_at_datetime(self) -> datetime:
        return datetime.fromtimestamp(self.stored_at, tz=UTC)


class JsonCache:
    def __init__(
        self,
        directory: Path,
        ttl_seconds: float,
        *,
        refresh: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._dir = directory
        self._ttl = ttl_seconds
        self._refresh = refresh
        self._clock = clock

    def now(self) -> float:
        return self._clock()

    @property
    def refresh(self) -> bool:
        """True when --refresh asked to ignore cached data."""
        return self._refresh

    def get(self, namespace: str, key: str, *, allow_stale: bool = False) -> CacheEntry | None:
        """Return a fresh entry, or None.

        With ``allow_stale`` (used as a fallback when the network fails), entries past
        their TTL are returned too, and ``--refresh`` does not apply.
        """
        if self._refresh and not allow_stale:
            return None
        path = self._path(namespace, key)
        try:
            if path.stat().st_size > MAX_ENTRY_BYTES:
                return None
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError) as exc:
            log.debug("ignoring unreadable cache entry %s: %s", path.name, type(exc).__name__)
            return None

        if not isinstance(raw, dict) or raw.get("key") != key or "value" not in raw:
            return None
        stored_at = raw.get("stored_at")
        if not isinstance(stored_at, int | float) or isinstance(stored_at, bool):
            return None
        now = self._clock()
        if stored_at > now + _CLOCK_SKEW_SECONDS:
            return None  # from the future: not trustworthy
        if not allow_stale and now - stored_at > self._ttl:
            return None
        return CacheEntry(value=raw["value"], stored_at=float(stored_at))

    def set(self, namespace: str, key: str, value: Any) -> float:
        """Store ``value`` atomically. Failures are logged, never raised. Returns the store time."""
        stored_at = self._clock()
        path = self._path(namespace, key)
        try:
            self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.parent.mkdir(exist_ok=True, mode=0o700)
            payload = json.dumps({"key": key, "stored_at": stored_at, "value": value})
            fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                os.replace(tmp_name, path)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
        except (OSError, TypeError, ValueError) as exc:
            log.warning("could not write cache entry in %s: %s", path.parent, exc)
        return stored_at

    def _path(self, namespace: str, key: str) -> Path:
        if not _NAMESPACE.match(namespace):
            raise ValueError(f"invalid cache namespace: {namespace!r}")
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self._dir / namespace / f"{digest}.json"
