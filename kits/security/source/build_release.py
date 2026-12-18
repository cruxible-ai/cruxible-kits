"""Build the security kit (dependency + audit loops) for Cruxible 0.8.1 through the public CLI.

    python source/build_release.py NEW_SCRATCH --providers-checkout PROVIDERS \
        [--published-wheels DIR]

The kit's own providers (OSV, SARIF) build offline from their sources and frozen
locks and are bundled in the kit with the provider runtime 0.7.0 wheel. The
general-purpose web provider is a published dependency: the kit names its
published build (delivery ``index``) and carries none of its files, and ``kit
add`` installs it by name from the consumer's provider index. Both wheels are
fetched from PyPI (or read from ``--published-wheels``) and must match the
sha256 recorded here and the reviewed providers source byte for byte: the
runtime the checkout at ``PROVIDERS_COMMIT``, web the commit it was published
from, ``WEB_COMMIT`` (read with ``git archive``; the checkout is never changed).
Provider installation may download the registry dependencies pinned by the
locks. No tests or private accept-tree helpers are used. A fresh publisher (which
holds the base kit from ``init``) installs the three provider builds, each
carrying its own shapes, then accepts the definitions and guidance; production
kit build validates the unchanged template against that exported closure, leaves
out every definition the base kit owns and records ``requires: base``. Only a
successful build replaces the committed release.

The release carries both loops: the dependency loop (SBOM, OSV, KEV, EPSS and the
dependency guidance) and the audit extension (code findings and coverage units,
the SARIF import Procedures with their provider, the audit Queries and the
hunter, verifier and coverage guidance). The reference pages under ``reference/``
ship as plain kit files.

The release also declares its recipes (``kit adopt``: ``source/recipes.json``, the
files under ``recipes/``, written by ``pilot/template.py``) and read-only scripts
(``kit run``: ``source/scripts.json``, the files under ``scripts/``). ``kit build
--recipes/--scripts`` renders every recipe with its defaults and examples (after
the recipes it depends on) and refuses unless each authors cleanly against the
exported closure, as it checks the automation template.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
KIT = SOURCE.parent
PROVIDERS = SOURCE / "providers"
sys.path.insert(0, str(KIT.parents[1] / "scripts"))
from build_kit import Session, adoption_args  # noqa: E402
from provider_build import (  # noqa: E402
    PROVIDERS_COMMIT,
    RUNTIME,
    RUNTIME_RELEASE,
    committed_tree,
    published_wheel,
    stage_runtime,
)

RELEASE = "1.5.0"
WEB_COMMIT = PROVIDERS_COMMIT
PACKAGES = ("security-osv-provider", "cruxible-provider-web", "security-sarif-provider")
PUBLISHED = {
    RUNTIME: RUNTIME_RELEASE,
    "cruxible-provider-web": (
        "0.7.2",
        "388de5ee13ae645333c0be102132e2b94a6c08184c3223ec3eaca29c64febfe9",
    ),
}
#: Providers the kit names as published dependencies (``kit build --default-provider``),
#: each with the sha256 of the lock its published wheel embeds (the vendored
#: ``uv.lock`` is the same bytes): kit add installs each by name at exactly its
#: version from the consumer's provider index.
DEFAULT_PROVIDERS = {
    "cruxible-provider-web": "a7273b018f08a47fee76bfeb415743f27feced6964bdbf13019f690020235b66",
}
#: The operations each bundled provider must install for the kit's Procedures.
REQUIRED = {
    "security-osv-provider": {"sbom.components", "osv.query", "osv.match"},
    "cruxible-provider-web": {"web.fetch", "web.fetch.pages"},
    "security-sarif-provider": {"sarif.findings"},
}
#: The kit this release requires: kit build leaves out what it owns (web., workspace.).
REQUIRES = {"base": "1.0.0"}
sys.path.insert(0, str(SOURCE / "pilot"))
sys.path.insert(0, str(PROVIDERS))

import build_registrations  # noqa: E402
import capabilities  # noqa: E402
import definitions as kit  # noqa: E402
import findings  # noqa: E402
import install  # noqa: E402
import template  # noqa: E402


def check_providers_checkout(checkout: Path) -> None:
    """Compare vendored web with the published commit, independent of the checkout HEAD."""
    for name in ("src", "pyproject.toml", "uv.lock"):
        upstream = committed_tree(
            checkout, WEB_COMMIT, f"packages/cruxible-provider-web/{name}"
        )
        vendored = PROVIDERS / "cruxible-provider-web" / name
        if upstream != _files(vendored):
            raise RuntimeError(
                f"{vendored} is not a copy of packages/cruxible-provider-web/{name} at "
                f"{WEB_COMMIT}"
            )


def _files(root: Path) -> dict[str, bytes]:
    """A file's bytes, or every file under a directory by relative path."""

    if root.is_file():
        return {root.name: root.read_bytes()}
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }


def embedded_lock(wheel: Path) -> bytes:
    """The ``uv.lock`` a published provider wheel embeds."""

    with zipfile.ZipFile(wheel) as archive:
        (name,) = [
            item
            for item in archive.namelist()
            if item.endswith(".dist-info/extra_metadata/uv.lock")
        ]
        return archive.read(name)


def check_registrations() -> None:
    """Refuse a kit provider registration that is not the one the kit's definitions render."""
    stale = [
        package
        for package in build_registrations.PACKAGES
        if not build_registrations.write(package, check=True)
    ]
    if stale:
        raise RuntimeError(
            f"stale registration.json in {stale}: run source/providers/build_registrations.py"
        )


def build_providers(
    root: Path, checkout: Path, env: dict[str, str], given: Path | None
) -> tuple[list[Path], Path]:
    """Lay out each provider package in scratch, never modifying the checkout.

    The kit's own providers build from their exact locked sources; the web
    provider's ``dist/`` holds the published wheel. Returns the package
    directories and the published runtime wheel they install with.
    """
    check_providers_checkout(checkout)
    check_registrations()
    root.mkdir()
    dependency = stage_runtime(checkout, root, given)

    def build(project: Path) -> Path:
        subprocess.run(
            [
                "uv",
                "build",
                "--wheel",
                "--offline",
                "--out-dir",
                str(project / "dist"),
                str(project),
            ],
            env=env,
            check=True,
        )
        return next((project / "dist").glob("*.whl"))

    projects = []
    for name in PACKAGES:
        project = root / name
        shutil.copytree(
            PROVIDERS / name,
            project,
            ignore=shutil.ignore_patterns("dist", ".venv", "__pycache__"),
        )
        subprocess.run(
            ["uv", "lock", "--check", "--offline"], cwd=project, env=env, check=True
        )
        if name in DEFAULT_PROVIDERS:
            # The published build: the kit records its wheel and the lock it embeds
            # and carries neither. The runtime wheel beside it resolves its closure,
            # so kit build's automation-template check seeds this build (the
            # template binds web operations by provider name); a consumer gets the
            # runtime from its own index. That runtime is the one web's lock pins.
            (project / "dist").mkdir()
            shutil.copyfile(dependency, project / "dist" / dependency.name)
            wheel = published_wheel(
                name, project / "dist", given, checkout, PUBLISHED[name], WEB_COMMIT
            )
            lock = (project / "uv.lock").read_bytes()
            version = tomllib.loads((project / "pyproject.toml").read_text())[
                "project"
            ]["version"]
            if version != PUBLISHED[name][0]:
                raise RuntimeError(
                    f"{name} source is {version}, not {PUBLISHED[name][0]}"
                )
            if (
                embedded_lock(wheel) != lock
                or hashlib.sha256(lock).hexdigest() != DEFAULT_PROVIDERS[name]
            ):
                raise RuntimeError(f"{wheel.name} does not embed the vendored uv.lock")
        else:
            build(project)
            shutil.copyfile(dependency, project / "dist" / dependency.name)
        projects.append(project)
    return projects, dependency


def build_release(
    session: Session, projects: list[Path], dependency: Path, out: Path
) -> None:
    session.initialize()
    installed = session.command("kit", "status", "--offline", "--json")
    held = {item["kit_id"]: item["version"] for item in installed.get("kits", ())}
    for kit_id, version in REQUIRES.items():
        if held.get(kit_id) != version:
            raise RuntimeError(
                f"the publisher holds {kit_id} {held.get(kit_id)}, not {version}"
            )
    for project in projects:
        (wheel,) = [
            p
            for p in (project / "dist").glob("*.whl")
            if not p.name.startswith("cruxible_provider_runtime-")
        ]
        installed = session.command(
            "provider",
            "install",
            str(wheel),
            "--lock",
            str(project / "uv.lock"),
            "--dependency",
            str(dependency),
            "--control-domain",
            project.name,
            "--commit",
            "--json",
            # Web's optional browser operation can be blocked. Check the
            # registration and every operation the kit actually uses below.
            check=project.name not in DEFAULT_PROVIDERS,
        )
        required = REQUIRED[project.name]
        ready = {
            row["operation"] for row in installed["operations"] if row["installed"]
        }
        if not installed.get("registered") or not required <= ready:
            raise RuntimeError(f"Provider not installed: {installed}")
    # Kinds first, without their layouts: a layout pins row Contracts, and a row may
    # name a ClaimType whose evidence rules name the kind. The layouts follow the
    # vocabulary, each a successor that only adds the layout.
    kinds, layouts = kit.staged_capture_kinds(
        {**kit.capture_kinds(), **findings.capture_kinds()}
    )

    session.captures("capture-kind", kinds)
    session.submit("vocabulary", kit.vocabulary())
    session.submit("capabilities", capabilities.change_set())
    session.submit("audit-vocabulary", findings.vocabulary())
    session.captures("capture-layout", layouts)
    session.submit("procedures", kit.procedures())
    session.submit("audit-procedures", findings.procedures())

    def store(path: Path) -> str:
        return str(session.command("body", "store", str(path), "--json")["digest"])

    for document in install.guidance_documents(
        store, names=(*install.DEPENDENCY_GUIDANCE, *install.GUIDANCE), references=False
    ):
        path = session.root / "guidance.json"
        path.write_text(json.dumps(document, indent=1) + "\n")
        result = session.command(
            "document",
            "propose",
            "--envelope",
            str(path),
            "--name",
            document["identity"].removeprefix("document:"),
            "--json",
        )
        if result.get("outcome", {}).get("status") != "landed":
            raise RuntimeError(f"Guidance did not land: {result}")
    if template.TEMPLATE.read_text() != template.render():
        raise RuntimeError("automation.json is stale: run source/pilot/template.py")
    stale = [
        str(path.relative_to(KIT))
        for path, content in template.rendered_recipes().items()
        if not path.is_file() or path.read_text() != content
    ]
    if stale:
        raise RuntimeError(f"{', '.join(stale)} stale: run source/pilot/template.py")
    args = [
        "kit",
        "build",
        "--id",
        "security",
        "--version",
        RELEASE,
        "--owns",
        "security.",
        # The deployment anchor it.asset (pilot/assets.py): held here until an IT asset
        # kit owns the it. prefix.
        "--owns",
        "it.",
        "--automation-template",
        str(template.TEMPLATE),
        "--out",
        str(out),
    ]
    for project in projects:
        option = (
            "--default-provider" if project.name in DEFAULT_PROVIDERS else "--provider"
        )
        args.extend((option, str(project)))
    # The recipes (kit adopt) and read-only scripts (kit run): kit build renders each
    # recipe with its defaults and examples and refuses unless it authors cleanly.
    args.extend(adoption_args(KIT, session.workspace))
    session.command(*args, "--json")
    built = json.loads((out / "cruxible-kit.json").read_bytes())
    requires = {
        item["kit_id"]: item["min_version"] for item in built.get("requires", ())
    }
    if requires != REQUIRES:
        raise RuntimeError(f"kit build recorded requires {requires}, not {REQUIRES}")


def refresh_files() -> None:
    spec = importlib.util.spec_from_file_location(
        "kit_files", KIT.parents[1] / "scripts/kits.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.write_files(KIT)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "scratch", type=Path, help="new directory; never reused or deleted"
    )
    parser.add_argument("--providers-checkout", required=True, type=Path)
    parser.add_argument(
        "--published-wheels",
        type=Path,
        help="directory holding the published runtime and web wheels (default: fetch from PyPI)",
    )
    args = parser.parse_args()
    session = Session(args.scratch)
    projects, dependency = build_providers(
        session.root / "providers",
        args.providers_checkout.resolve(),
        session.env,
        args.published_wheels.resolve() if args.published_wheels else None,
    )
    out = session.root / "release"
    try:
        session.start()
        build_release(session, projects, dependency, out)
    finally:
        session.stop()
    for name in ("artifacts", "providers", "bodies"):
        target = KIT / name
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(out / name, target)
    shutil.copyfile(out / "cruxible-kit.json", KIT / "cruxible-kit.json")
    refresh_files()
    print(
        f"Built security:{RELEASE} for Cruxible 0.8.1 in {KIT}; transcript: {session.root / 'commands.jsonl'}"
    )


if __name__ == "__main__":
    main()
