"""Verify publisher inputs against immutable cruxible-providers archives and PyPI."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

PROVIDERS_COMMIT = "67eae5f64496f26585622c1ac7d65ee1c2c5208f"
RUNTIME = "cruxible-provider-runtime"
RUNTIME_RELEASE = (
    "0.7.0",
    "b0788443e384855439ad89fbac12f31cc3361588724e116f1d3be6c6428ffca8",
)


def stage_runtime(checkout: Path, root: Path, given: Path | None) -> Path:
    """Stage the source beside editable locks and the verified wheel for installation."""
    for name, content in committed_tree(
        checkout, PROVIDERS_COMMIT, f"packages/{RUNTIME}"
    ).items():
        target = root / RUNTIME / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return published_wheel(
        RUNTIME, root, given, checkout, RUNTIME_RELEASE, PROVIDERS_COMMIT
    )


def committed_tree(checkout: Path, commit: str, path: str) -> dict[str, bytes]:
    """Every file under ``path`` at ``commit``, by relative path (``git archive``: the
    checkout's working tree and HEAD are never touched)."""

    import io
    import tarfile

    archive = subprocess.run(
        ["git", "-C", str(checkout), "archive", "--format=tar", commit, path],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
        capture_output=True,
        check=True,
    ).stdout
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            if member.isfile() and "__pycache__" not in member.name.split("/"):
                handle = tar.extractfile(member)
                assert handle is not None
                # A file path keys by its name, as ``_files`` reads one file.
                name = (
                    PurePosixPath(member.name).name
                    if member.name == path
                    else member.name.removeprefix(path.rstrip("/") + "/")
                )
                files[name] = handle.read()
    return files


def published_wheel(
    package: str,
    root: Path,
    given: Path | None,
    checkout: Path,
    release: tuple[str, str],
    commit: str,
) -> Path:
    """The published wheel of ``package`` at its recorded version, verified, in ``root``.

    Copied from ``given`` when named, otherwise downloaded from PyPI. Refuses unless
    its sha256 is the recorded one and its package files are the reviewed source at
    its commit byte for byte.
    """

    version, sha256 = release
    filename = f"{package.replace('-', '_')}-{version}-py3-none-any.whl"
    path = root / filename
    if given is not None:
        shutil.copyfile(given / filename, path)
    else:
        with urllib.request.urlopen(
            f"https://pypi.org/pypi/{package}/{version}/json", timeout=60
        ) as response:
            urls = json.load(response)["urls"]
        url = next(item["url"] for item in urls if item["filename"] == filename)
        with urllib.request.urlopen(url, timeout=300) as response:
            path.write_bytes(response.read())
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != sha256:
        raise RuntimeError(f"{path} has sha256 {digest}, not the published {sha256}")
    with zipfile.ZipFile(path) as wheel:
        packaged = {
            name: wheel.read(name)
            for name in wheel.namelist()
            if ".dist-info/" not in name and not name.endswith("/")
        }
    source = f"packages/{package}/src"
    if packaged != committed_tree(checkout, commit, source):
        raise RuntimeError(f"{path.name} is not the source at {commit}")
    return path
