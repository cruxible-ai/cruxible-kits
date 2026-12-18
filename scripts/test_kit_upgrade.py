"""Exercise a real pre-0.8 install and a Core upgrade in one disposable state root.

Requires uv, PyPI and history through the iot-fleet 2.1.0 release commit.
Core 0.8 refuses to create the old ClaimTypes, so seed with the last 0.7 CLI.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from cruxible_client.kits import read_kit_directory

from build_kit import ROOT, Session
from kits import _index_urls, install

PREVIOUS = "c5b6b0e654f59090e9c756f8f4c78cd2dea85eec"
FLEET = Path("kits/iot-fleet")


def test_index_override_keeps_private_indexes_separate(monkeypatch) -> None:
    monkeypatch.setenv(
        "CRUXIBLE_KIT_CHECK_PROVIDER_INDEX_URL", "https://private.test/simple/"
    )
    assert _index_urls(None) == ("https://private.test/simple/",)
    assert _index_urls(["https://pypi.org/simple"]) == (
        "https://pypi.org/simple",
        "https://files.pythonhosted.org/",
    )
    private = ["file:///index/", "https://wheels.test/"]
    assert _index_urls(private) == tuple(private)


def _previous_release(root: Path) -> Path:
    archive = subprocess.check_output(
        ["git", "archive", "--format=tar", PREVIOUS, str(FLEET)], cwd=ROOT
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(root, filter="data")
    return root / FLEET


def _old_cli(root: Path) -> str:
    env = root / "old"
    subprocess.run(["uv", "venv", "--python", sys.executable, str(env)], check=True)
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--python",
            str(env / "bin/python"),
            "cruxible==0.7.4",
        ],
        check=True,
    )
    return str(env / "bin/cruxible")


def test_upgrade_with_local_edits_live_claims_and_telemetry() -> None:
    with tempfile.TemporaryDirectory(prefix="kit-up-") as scratch:
        root = Path(scratch)
        old = _previous_release(root)
        current = ROOT / FLEET
        prior = read_kit_directory(old).manifest
        release = read_kit_directory(current)
        session = Session(root / "run")
        binary = session.binary
        session.binary = _old_cli(root)
        run = session.command
        try:
            session.start()
            session.initialize()
            added = run("kit", "add", str(old), "--commit", "--yes", "--json")
            assert (added["status"], added["version"]) == ("accepted", "2.1.0")
            seed = session.write(
                "site",
                {
                    "because": "Commission the north yard.",
                    "changes": [
                        {
                            "op": "create",
                            "subject_kind": "fleet.site",
                            "label": "site",
                            "key": {"name": "yard-north"},
                        },
                        {
                            "op": "set",
                            "subject": {"created": "site"},
                            "field": "title",
                            "value": "My North Yard",
                        },
                    ],
                },
            )
            for recipe in (
                ("iot-fleet",),
                (
                    "iot-fleet:telemetry",
                    "--param",
                    "name=hub",
                    "--param",
                    "relative_path=telemetry/hub.json",
                ),
            ):
                adopted = run("kit", "adopt", *recipe, "--yes", "--json")
                assert adopted["outcome"]["status"] == "landed"
        finally:
            session.stop()

        session.binary = binary
        try:
            session.start()
            run("compiler", "upgrade", "--yes")
            # Make one genuine local succession before accepting the release.
            path = "claim-types/fleet.site/region.json"
            region = json.loads(release.contents()[path])
            region["lifecycle"]["predecessor_digest"] = prior.digests()[path]
            region["description"] = "An operator's local region."
            session.write(
                "local",
                {
                    "because": "Use our regional terminology.",
                    "definitions": [
                        {
                            "kind": "claim_type_succession",
                            "successor": region,
                            "carry_all": True,
                        }
                    ],
                },
            )
            result = install(session, current, release, "--keep-local-edits")
            assert result["transition"] == "upgrade"
            assert result["installed_version"] == prior.version
            assert result["version"] == "2.2.0"

            def card(ref: str) -> dict:
                return run("get", ref, "--json")["card"]

            assert (
                card("ClaimType:fleet.site.region")["description"]
                == region["description"]
            )
            plan = {row["identity"]: row for row in result["plan"]}
            title = plan["ClaimType:fleet.site.title"]
            assert title["action"] == "replace" and title["dependent_count"] == 1
            site = card("fleet.site/yard-north")
            (claim,) = [c for c in site["claims"] if c["predicate"] == "title"]
            assert claim["claim"] == seed["changes"][1]["claim"]
            assert claim["value"] == "My North Yard" and not claim["flags"]

            (before,) = prior.providers
            (after,) = release.manifest.providers
            assert before.build != after.build
            assert {row["identity"] for row in result["repins"]} == {
                "Line:fleet.telemetry-ingest.hub",
                "Line:fleet.sensor-health.hub",
                "Line:fleet.anomaly-ingest.hub",
            }
            for row in result["repins"]:
                assert row["action"] == "successor"
                assert (row["from_build"], row["to_build"]) == (
                    before.build,
                    after.build,
                )
            mandate = "fleet.telemetry-ingest.hub-settle"
            (carry,) = [
                item
                for item in result["automation_carries"]
                if item["identity"] == f"ProcedureMandate:{mandate}"
            ]
            assert carry["old_line_digest"] != carry["new_line_digest"]
            assert carry["loses_settle"] and carry["demotion"] == "kit_change"
            live = card(f"Mandate:{mandate}")
            assert live["line"] == f"{carry['line']}@{carry['new_line_digest']}"
            assert live["grants"] == "propose" and live["state"] == "active"
        finally:
            session.stop()
