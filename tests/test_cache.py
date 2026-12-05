from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnprio.sources.cache import JsonCache


class Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_round_trip_and_ttl(tmp_path: Path) -> None:
    clock = Clock()
    cache = JsonCache(tmp_path, ttl_seconds=60, clock=clock)
    cache.set("ns", "key", {"a": [1, 2]})
    entry = cache.get("ns", "key")
    assert entry is not None
    assert entry.value == {"a": [1, 2]}
    assert entry.stored_at == clock.now

    clock.now += 61
    assert cache.get("ns", "key") is None
    stale = cache.get("ns", "key", allow_stale=True)
    assert stale is not None
    assert stale.value == {"a": [1, 2]}


def test_refresh_skips_fresh_reads_but_allows_stale_fallback(tmp_path: Path) -> None:
    JsonCache(tmp_path, 60).set("ns", "key", 1)
    cache = JsonCache(tmp_path, 60, refresh=True)
    assert cache.get("ns", "key") is None
    entry = cache.get("ns", "key", allow_stale=True)
    assert entry is not None
    assert entry.value == 1


def test_keys_are_hashed_so_paths_cannot_escape(tmp_path: Path) -> None:
    cache = JsonCache(tmp_path / "cache", 60)
    cache.set("ns", "../../etc/passwd", "x")
    files = list((tmp_path / "cache").rglob("*.json"))
    assert len(files) == 1
    assert files[0].parent == tmp_path / "cache" / "ns"
    assert not (tmp_path / "etc").exists()


def test_invalid_namespace_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="namespace"):
        JsonCache(tmp_path, 60).set("../evil", "k", 1)


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        json.dumps({"key": "other-key", "stored_at": 1_000_000.0, "value": 1}),
        json.dumps({"key": "key", "stored_at": "yesterday", "value": 1}),
        json.dumps({"key": "key", "stored_at": 9_999_999_999.0, "value": 1}),  # future
        json.dumps({"key": "key", "stored_at": 1_000_000.0}),  # no value
    ],
)
def test_corrupt_or_tampered_entries_are_misses(tmp_path: Path, content: str) -> None:
    cache = JsonCache(tmp_path, 60, clock=Clock())
    cache.set("ns", "key", 1)
    (path,) = (tmp_path / "ns").glob("*.json")
    path.write_text(content)
    assert cache.get("ns", "key", allow_stale=True) is None


def test_unwritable_cache_does_not_raise(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    cache = JsonCache(blocker, 60)
    cache.set("ns", "key", 1)  # logs a warning instead of failing the run
    assert cache.get("ns", "key") is None


def test_no_temp_files_left_behind(tmp_path: Path) -> None:
    cache = JsonCache(tmp_path, 60)
    for i in range(5):
        cache.set("ns", f"k{i}", i)
    assert sorted(p.name.startswith(".tmp-") for p in (tmp_path / "ns").iterdir()) == [False] * 5
