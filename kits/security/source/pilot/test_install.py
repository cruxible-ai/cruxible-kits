"""Pilot payloads must be valid writes even without a vulnerability watch list."""

import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import definitions  # noqa: E402


def test_watch_subjects_are_optional_and_never_inherited(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    watch = tmp_path / "watch.json"
    paths = definitions.write_all(tmp_path, watch=[], now=now)
    assert watch not in paths and not watch.exists()
    assert watch in definitions.write_all(tmp_path, watch=["CVE-2021-44228"], now=now)
    with pytest.raises(ValueError, match="old watch.json"):
        definitions.write_all(tmp_path, watch=[], now=now)
