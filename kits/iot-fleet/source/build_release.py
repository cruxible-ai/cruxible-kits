"""Build the iot-fleet 2.2.0 kit (vocabulary, provider, Procedures, recipes, guidance)
through the public CLI.

    python kits/iot-fleet/source/build_release.py /short/new/scratch \
        [--providers-checkout ../cruxible-providers]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SOURCE = Path(__file__).resolve().parent
KIT = SOURCE.parent
ROOT = KIT.parents[1]
PROVIDERS_DIR = SOURCE / "providers"
sys.path.insert(0, str(ROOT / "scripts"))
from build_kit import Session, adoption_args  # noqa: E402
from provider_build import stage_runtime  # noqa: E402

REQUIRES = {"base": "1.0.0"}

sys.path.insert(0, str(SOURCE))
import automation as auto  # noqa: E402
import definitions as defs  # noqa: E402


def build_provider(
    root: Path, checkout: Path, env: dict[str, str], given: Path | None
) -> tuple[Path, Path]:
    root.mkdir()
    runtime = stage_runtime(checkout, root, given)
    project = root / auto.PROVIDER_PACKAGE
    shutil.copytree(
        PROVIDERS_DIR / auto.PROVIDER_PACKAGE,
        project,
        ignore=shutil.ignore_patterns("dist", ".venv", "__pycache__", ".pytest_cache"),
    )
    subprocess.run(
        ["uv", "lock", "--check", "--offline"], cwd=project, env=env, check=True
    )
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
    dep = project / "dist" / runtime.name
    shutil.copyfile(runtime, dep)
    return project, dep


def _load_script(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scratch", type=Path)
    parser.add_argument(
        "--providers-checkout",
        type=Path,
        default=ROOT.parent / "cruxible-providers",
    )
    parser.add_argument(
        "--published-wheels", type=Path, help="local PyPI wheel directory"
    )
    args = parser.parse_args()

    auto.write_registration(check=False)
    auto.write_templates()

    session = Session(args.scratch)
    project, dep = build_provider(
        session.root / "providers",
        args.providers_checkout.resolve(),
        session.env,
        args.published_wheels,
    )
    out = session.root / "release"
    session.start()
    try:
        session.initialize()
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
            str(dep),
            "--control-domain",
            auto.PROVIDER_PACKAGE,
            "--commit",
            "--json",
        )
        ready = {
            row["operation"] for row in installed["operations"] if row["installed"]
        }
        if not installed.get("registered") or "telemetry.analyze" not in ready:
            raise RuntimeError(f"Provider install failed: {installed}")

        base_kinds, layout_kinds = auto.staged_capture_kinds()

        session.captures("capture-kind", base_kinds)
        session.submit(
            "vocabulary", defs.vocabulary_change_set(list(auto.ROW_CONTRACTS))
        )
        session.submit("capabilities", auto.capabilities_change_set())
        session.captures("capture-layout", layout_kinds)
        session.submit("procedures", auto.procedures_change_set())

        def store(path: Path) -> str:
            return str(session.command("body", "store", str(path), "--json")["digest"])

        for document in defs.guidance_documents(store):
            name = document["identity"].removeprefix("document:")
            doc_path = session.root / f"document.{name}.json"
            doc_path.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")
            res = session.command(
                "document",
                "propose",
                "--envelope",
                str(doc_path),
                "--name",
                name,
                "--json",
            )
            if res.get("outcome", {}).get("status") != "landed":
                raise RuntimeError(f"document {name} did not land: {res}")

        cmd = [
            "kit",
            "build",
            "--id",
            defs.KIT_ID,
            "--version",
            defs.VERSION,
            "--owns",
            "fleet.",
            "--automation-template",
            str(KIT / "automation.json"),
            "--provider",
            str(project),
            "--out",
            str(out),
        ]
        cmd.extend(adoption_args(KIT, session.workspace))
        session.command(*cmd, "--json")
        built = json.loads((out / "cruxible-kit.json").read_bytes())
        requires = {
            item["kit_id"]: item["min_version"] for item in built.get("requires", ())
        }
        if requires != REQUIRES:
            raise RuntimeError(
                f"kit build recorded requires {requires}, not {REQUIRES}"
            )
    finally:
        session.stop()

    for name in ("artifacts", "providers", "bodies"):
        target = KIT / name
        if target.exists():
            shutil.rmtree(target)
        if (out / name).is_dir():
            shutil.copytree(out / name, target)
    shutil.copyfile(out / "cruxible-kit.json", KIT / "cruxible-kit.json")
    _load_script(ROOT / "scripts" / "kits.py", "kits_script").write_files(KIT)
    print(f"Built {defs.KIT_ID}:{defs.VERSION} in {KIT}")


if __name__ == "__main__":
    main()
