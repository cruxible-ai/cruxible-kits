"""Check and publish the kits in this repository.

    python scripts/kits.py check               # install each kit on a fresh scratch daemon
    python scripts/kits.py check --kit security --kit iot-fleet
    python scripts/kits.py check --kit-dir /tmp/pulled
    python scripts/kits.py files               # rewrite each manifest's inert-file list
    python scripts/kits.py publish [--dry-run]  # push versions the registry lacks

A kit's inert files are its top-level Markdown (README.md, reference.md), everything
under ``examples/`` and ``reference/``, every agent skill under ``skills/<name>/``, the automation
template its manifest names (``automation_template``, D-R48) and the recipe and script
files its manifest declares (``recipes`` under ``recipes/``, ``scripts`` under
``scripts/``: Cruxible 0.8.1's ``kit adopt`` and ``kit run``). They travel in the
bundle for the kit's reader (``cruxible kit pull``) but stay out of the
release's content digest, so a docs fix keeps every definition digest; the image digest
still changes, so a published version needs a patch bump for one.

``check`` needs the core package (``cruxible``) as well as ``cruxible-client``: it
checks canonical artifacts, packing, files, links and generated references, commits
the exact preview via the CLI, checks the receipt and dry-runs every template and
recipe. Provider installs may need network access. Use --provider-index-url or
CRUXIBLE_KIT_CHECK_PROVIDER_INDEX_URL to configure the scratch daemon.

A published version is immutable: if the registry already holds a kit's version
tag, its manifest digest must equal the one this repository builds, and a
different digest fails instead of overwriting. Publishing needs
CRUXIBLE_REGISTRY, CRUXIBLE_REGISTRY_USERNAME and CRUXIBLE_REGISTRY_PASSWORD.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from cruxible_client.artifacts import RegistryClient, pack_artifact, parse_reference
from cruxible_client.artifacts.registry import RegistryRefusal
from cruxible_client.contracts.canonical import pretty_canonical_bytes
from cruxible_client.contracts.kits import (
    KIT_MANIFEST_FILE,
    KitBundle,
    KitFile,
    kit_file_entry,
)
from cruxible_client.kits import (
    KIT_ARTIFACT,
    kit_skill_directory_name,
    read_kit_directory,
)

ROOT = Path(__file__).resolve().parents[1]
NAMESPACE = os.environ.get("CRUXIBLE_KIT_NAMESPACE", "ghcr.io/cruxible-ai/kits")


def _kits() -> list[Path]:
    return sorted(path for path in (ROOT / "kits").iterdir() if path.is_dir())


def _reference_problems(directory: Path) -> list[str]:
    """A kit with ``source/reference.py`` generates its README sections and reference.md
    from its definitions; report where the committed files differ."""

    script = directory / "source" / "reference.py"
    if not script.is_file():
        return []
    spec = importlib.util.spec_from_file_location(f"{directory.name}_reference", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module by name
    spec.loader.exec_module(module)
    return list(module.check(directory))


_INERT_DIRECTORIES = ("examples", "reference", "skills")
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _automation_template(directory: Path) -> str | None:
    """The automation template the manifest names (D-R48), a kit file at that path."""

    manifest = directory / KIT_MANIFEST_FILE
    if not manifest.is_file():
        return None
    named = json.loads(manifest.read_bytes()).get("automation_template")
    return named if isinstance(named, str) else None


def _adoption_paths(directory: Path) -> list[str]:
    """The recipe and script files the manifest declares (``kit adopt`` / ``kit run``)."""

    manifest = directory / KIT_MANIFEST_FILE
    if not manifest.is_file():
        return []
    raw = json.loads(manifest.read_bytes())
    paths = []
    for label in ("recipes", "scripts"):
        for item in raw.get(label) or ():
            path = item.get("path") if isinstance(item, dict) else None
            if not isinstance(path, str):
                raise ValueError(f"a declared {label[:-1]} names no path")
            if not (directory / path).is_file():
                raise ValueError(
                    f"the manifest declares {label[:-1]} file {path}, which is missing"
                )
            paths.append(path)
    return paths


def _inert_paths(directory: Path) -> list[str]:
    """The kit's inert files: top-level Markdown, ``examples/``, ``reference/``, ``skills/``, the
    automation template the manifest names and its declared recipe and script files."""

    paths = [path.name for path in directory.glob("*.md") if path.is_file()]
    template = _automation_template(directory)
    if template is not None:
        if not (directory / template).is_file():
            raise ValueError(
                f"the manifest names automation template {template}, which is missing"
            )
        paths.append(template)
    paths += _adoption_paths(directory)
    for name in _INERT_DIRECTORIES:
        root = directory / name
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            relative = path.relative_to(directory)
            if any(
                part.startswith(".") or part == "__pycache__" for part in relative.parts
            ):
                continue
            if path.is_symlink():
                raise ValueError(f"{relative.as_posix()} is a symbolic link")
            if path.is_file():
                paths.append(relative.as_posix())
    return sorted(set(paths))


def _inert_files(directory: Path) -> tuple[KitFile, ...]:
    return tuple(
        kit_file_entry(path, (directory / path).read_bytes())
        for path in _inert_paths(directory)
    )


def _skill_link_problems(directory: Path, kit_id: str) -> list[str]:
    """Relative links in a skill must resolve in the installed skills tree:
    each skill becomes its own ``<kit>-<skill>/`` directory beside the others, so a
    link may reach its own skill or a sibling whose installed name is its own, never
    the kit's README or reference (name those instead)."""

    skills = (directory / "skills").resolve()
    problems = []
    for path in sorted(skills.rglob("*.md")) if skills.is_dir() else ():
        for target in _LINK.findall(path.read_text(encoding="utf-8")):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            resolved = (path.parent / target.partition("#")[0]).resolve()
            where = path.relative_to(skills.parent).as_posix()
            if not resolved.is_relative_to(skills) or resolved == skills:
                problems.append(f"{where} links outside the kit's skills: {target}")
                continue
            own = path.relative_to(skills).parts[0]
            linked = resolved.relative_to(skills).parts[0]
            if linked != own and kit_skill_directory_name(kit_id, linked) != linked:
                problems.append(
                    f"{where} links to skill {linked}, which installs as "
                    f"{kit_skill_directory_name(kit_id, linked)}: {target}"
                )
            elif not resolved.exists():
                problems.append(f"{where} links to a missing file: {target}")
    return problems


def write_files(directory: Path) -> bool:
    """Rewrite one manifest's inert-file list from the directory; True when it changed."""

    manifest_path = directory / KIT_MANIFEST_FILE
    manifest = json.loads(manifest_path.read_bytes())
    files = [item.model_dump(mode="json") for item in _inert_files(directory)]
    if files:
        manifest["files"] = files
    else:
        manifest.pop("files", None)
    content = pretty_canonical_bytes(manifest)
    if content == manifest_path.read_bytes():
        return False
    manifest_path.write_bytes(content)
    return True


def files() -> int:
    for directory in _kits():
        changed = write_files(directory)
        print(f"{'wrote' if changed else 'same '} {directory.name} {KIT_MANIFEST_FILE}")
    return 0


def _refusal(error: BaseException) -> str:
    """A refusal as the daemon's error envelope names it: its code, else its class."""

    code = getattr(error, "error_code", None)
    return f"{code if isinstance(code, str) else type(error).__name__}: {error}"


def _format_refusals(bundle: KitBundle) -> list[str]:
    """Each artifact the core refuses on reading the bundle, as ``kit add`` reads it."""

    from cruxible_core.claims.closure import parse_dependency_artifact

    digests = bundle.manifest.digests()
    refused = []
    for path, content in bundle.contents().items():
        try:
            state = parse_dependency_artifact(path, content)
            if state is None:
                raise ValueError("not a definition artifact")
            if pretty_canonical_bytes(json.loads(content)) != content:
                raise ValueError("not in canonical form")
            if state.artifact_digest != digests[path]:
                raise ValueError("does not match its manifest digest")
            if state.lifecycle.state != "live" or state.lifecycle.predecessor_digest:
                raise ValueError("not a live, lineage-free snapshot")
        except Exception as error:  # noqa: BLE001 - every refusal is a finding
            refused.append(f"{path}: {_refusal(error)}")
    return refused


def install(
    session: Any, directory: Path, bundle: KitBundle, *options: str
) -> dict[str, Any]:
    """Commit exactly the previewed change, then match the installed receipt."""
    manifest = bundle.manifest
    args = ("kit", "add", str(directory.resolve()), *options)
    preview = session.command(*args, "--json")
    if preview["status"] != "would_propose":
        raise ValueError(
            f"kit add preview: {preview['status']} {preview.get('detail')}"
        )
    result = session.command(
        *args, "--commit", "--at", preview["coordinate"]["git_oid"], "--json"
    )
    if result["status"] != "accepted" or not result.get("proposal_id"):
        raise ValueError(f"kit add: {result['status']} {result.get('detail')}")
    status = session.command("kit", "status", "--offline", "--json")
    (receipt,) = [kit for kit in status["kits"] if kit["kit_id"] == manifest.kit_id]
    if (
        status.get("resumes")
        or receipt["version"] != manifest.version
        or receipt["content_digest"] != manifest.content_digest
        or receipt.get("bundle_digest") != manifest.pinned_bundle_digest
        or receipt["provenance"] != result["provenance"]
        or not all(item["met"] for item in receipt["requires"])
        or (not options and (receipt["drifted"] or receipt["kept"]))
    ):
        raise ValueError(f"unexpected kit receipt: {receipt}")
    expected = {
        provider.provider_id: (
            provider.version,
            provider.wheel.sha256,
            provider.delivery,
        )
        for provider in manifest.providers
    }
    ready = {
        row["provider_id"]: (
            row["installed_version"],
            row["wheel_sha256"],
            row["delivery"],
        )
        for row in receipt["providers"]
        if row["state"] == "installed"
    }
    if ready != expected:
        raise ValueError(f"expected providers {expected}, got {receipt['providers']}")
    return result


def _check_install(
    directory: Path, bundle: KitBundle, provider_index_urls: tuple[str, ...]
) -> None:
    from build_kit import Session, definition_write
    from cruxible_client.contracts.kit_recipes import (
        preflight_values,
        render_with_dependencies,
    )
    from cruxible_client.kits import kit_automation_template

    with tempfile.TemporaryDirectory(prefix="kits-") as scratch:
        session = Session(
            Path(scratch) / "run", provider_index_urls=provider_index_urls
        )
        try:
            session.start()
            session.initialize()
            install(session, directory, bundle)
            contents = bundle.file_contents()
            if template := bundle.manifest.automation_template:
                kit_automation_template(bundle)
                session.write(
                    "automation",
                    definition_write(json.loads(contents[template])),
                    dry_run=True,
                )
            recipes = bundle.manifest.recipes
            for i, recipe in enumerate(recipes):
                rendered = render_with_dependencies(
                    recipes, recipe.name, contents, preflight_values(recipe)
                )
                try:
                    session.write(
                        f"recipe-{i}", definition_write(rendered), dry_run=True
                    )
                except RuntimeError as error:
                    raise ValueError(f"recipe {recipe.name}: {error}") from error
        finally:
            session.stop()


def check(
    names: list[str], directories: list[Path], provider_index_urls: tuple[str, ...]
) -> int:
    local = {path.name: path for path in _kits()}
    unknown = set(names) - local.keys()
    if unknown:
        print(f"unknown kit(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 1
    selected = [local[name] for name in dict.fromkeys(names)]
    if not names and not directories:
        selected = list(local.values())
    failures = 0
    for directory in selected + directories:
        try:
            bundle = read_kit_directory(directory)
            if directory in selected and bundle.manifest.kit_id != directory.name:
                raise ValueError(f"manifest names kit {bundle.manifest.kit_id}")
            refused = _format_refusals(bundle)
            if refused:
                raise ValueError(
                    "does not install on this core:\n  " + "\n  ".join(refused)
                )
            first = pack_artifact(KIT_ARTIFACT, bundle).digest
            second = pack_artifact(KIT_ARTIFACT, read_kit_directory(directory)).digest
            if first != second:
                raise ValueError("packing is not deterministic")
            if bundle.manifest.files != _inert_files(directory):
                raise ValueError(
                    "the manifest's inert files are stale: run scripts/kits.py files"
                )
            links = _skill_link_problems(directory, bundle.manifest.kit_id)
            if links:
                raise ValueError("; ".join(links))
            # Pulled files are data. Only run reference generators in this checkout.
            stale = _reference_problems(directory) if directory in selected else []
            if stale:
                raise ValueError("; ".join(stale))
            _check_install(directory, bundle, provider_index_urls)
        except Exception as error:  # noqa: BLE001 - report every kit, then fail
            failures += 1
            print(f"FAIL {directory.name}: {error}", file=sys.stderr)
            continue
        print(
            f"ok   {bundle.manifest.kit_id} {bundle.manifest.version} "
            f"content {bundle.manifest.content_digest} image {first}"
        )
    return 1 if failures else 0


def publish(*, dry_run: bool) -> int:
    failures = 0
    with RegistryClient() as registry:
        for directory in _kits():
            bundle = read_kit_directory(directory)
            image = pack_artifact(KIT_ARTIFACT, bundle)
            ref = parse_reference(
                f"{NAMESPACE}/{bundle.manifest.kit_id}:{bundle.manifest.version}"
            )
            try:
                published = registry.pull(ref).digest
            except RegistryRefusal as error:
                # The client answers a missing tag as a typed refusal. Only a 404 means
                # absent: a 401/403 (anonymous, or credentials without read access)
                # may hide a published version, so it stops the run.
                if error.reason != "not_found" or error.status != 404:
                    raise
                published = None
            if published == image.digest:
                print(f"have {ref}@{image.digest}")
                continue
            if published is not None:
                failures += 1
                print(
                    f"FAIL {ref} is already published as {published}; "
                    f"bump the version instead of changing it ({image.digest})",
                    file=sys.stderr,
                )
                continue
            if dry_run:
                print(f"would push {ref}@{image.digest}")
                continue
            print(f"push {ref.pinned(registry.push(image, ref))}")
    return 1 if failures else 0


def _index_urls(options: list[str] | None) -> tuple[str, ...]:
    """Pin the requested index and any separate hosts serving its locked wheels."""
    urls = (
        options or os.environ.get("CRUXIBLE_KIT_CHECK_PROVIDER_INDEX_URL", "").split()
    )
    # Core defaults include the wheel host for PyPI's Simple API. An explicit
    # PyPI URL must work identically, without adding PyPI to a private index.
    if any(url.rstrip("/") == "https://pypi.org/simple" for url in urls):
        urls = [*urls, "https://files.pythonhosted.org/"]
    return tuple(dict.fromkeys(urls))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    checking = commands.add_parser("check")
    checking.add_argument(
        "--kit", action="append", default=[], help="local kit name (repeatable)"
    )
    checking.add_argument(
        "--kit-dir",
        type=Path,
        action="append",
        default=[],
        help="path to a pulled kit (repeatable)",
    )
    checking.add_argument(
        "--provider-index-url",
        action="append",
        help="provider index or locked wheel origin (repeatable)",
    )
    commands.add_parser("files")
    publishing = commands.add_parser("publish")
    publishing.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.command == "check":
        return check(args.kit, args.kit_dir, _index_urls(args.provider_index_url))
    if args.command == "files":
        return files()
    return publish(dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
