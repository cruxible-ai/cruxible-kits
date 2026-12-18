# Building the security kit for Cruxible 0.8.1

The release is the dependency loop in `pilot/`: SBOM import, OSV, KEV, EPSS,
pair Subjects, triage queries and the governed dependency-judgment guidance;
and the audit extension (`pilot/findings.py`): code findings, coverage units,
the SARIF import Procedures and provider, the audit Queries and the hunter,
verifier and coverage guidance. The reference pages (`../reference/`) ship as
plain kit files.
Kit 1.5.0 owns `security.` and `it.` and requires the base kit. Use a Python
environment with Core and client 0.8.1 and provider runtime 0.7.0. The CLI next
to that interpreter (or `CRUXIBLE_BIN`) must be the same Core version.

```sh
python source/build_release.py /short/new/scratch --providers-checkout /path/to/cruxible-providers
```

The scratch directory must not exist. Its daemon socket requires a short path.
Only scratch and this kit directory are written; the core and providers
checkouts are read-only (the builder reads other commits with `git archive`).
`uv` and cached hatchling 1.33.0 are needed (1.32.1 was yanked): the kit's own
providers build with `uv build --offline`, and the three committed locks are
checked, never re-resolved.

The recipes `kit adopt` renders (`../recipes/*.json`, declared in
`recipes.json`) are written by `pilot/template.py` from the same definitions as
`../automation.json` (`python pilot/template.py --check` fails when any is stale,
and the builder refuses then); the read-only scripts `kit run` executes
(`../scripts/export_vex.py`, `../scripts/init_plan.py`) are declared in
`scripts.json`. The builder passes both to `kit build --recipes/--scripts`
(`scripts/build_kit.py`'s `adoption_args`), which renders every recipe with its
defaults and examples and refuses the build unless each authors cleanly against
the kit's exported definitions. Recipes and scripts are inert kit files: they
change the manifest's `bundle_digest`, never its `content_digest`.

The kit's own providers, OSV and SARIF (each 0.2.0.dev0; their pure operations
are `@derive` functions), are bundled: the kit carries their wheels and locks
with the `cruxible-provider-runtime` 0.7.0 wheel their locks name by path.
`cruxible-provider-web` 0.7.2 is an index dependency. Its published wheel
embeds a lock that pins the same runtime. The builder downloads both wheels
from PyPI or copies them from `--published-wheels DIR`. It verifies the pinned
SHA-256 hashes, checks installed package files against commit
`67eae5f64496f26585622c1ac7d65ee1c2c5208f` using `git archive`, and compares
the vendored web `src/`, `pyproject.toml` and `uv.lock` byte for byte.
The provider checkout can remain on another branch. Only `web.fetch` and
`web.fetch.pages` are needed for this kit. Browser support is optional.

The builder uses the public CLI to initialize a fresh publisher (which holds the
base kit from `init`), install the three provider builds, author the CaptureKinds
(without their layouts), the vocabulary, the kit's four capabilities, the
layouts, the Procedures for both loops, and store/author the four guidance
Documents. It does not author adopter Lines, Mandates, Triggers or Runbooks.
Production `kit build` validates the exact committed automation template against
the exported closure, leaves out every definition the base kit owns (`web.`,
`workspace.`) and records `requires: base >= 1.0.0`; the builder refuses any
other `requires`. Only then are the manifest, artifacts, provider files and
Document bodies copied into the kit.

The two kit providers' `registration.json` files are written from the kit's own
definitions by `providers/build_registrations.py` (each operation names the kit
capability it serves and carries byte-for-byte copies of its Contracts and
layouts). The builder refuses a stale registration; after changing a capability,
a Contract or a layout, run it first:

```sh
python providers/build_registrations.py
```
`SOURCE_DATE_EPOCH` fixes the kit providers' wheel timestamps. The inert-file manifest is refreshed
last; command receipts and daemon logs remain under scratch. The daemon is
stopped even when authoring/building fails.

After changing docs/examples, refresh only this kit's inert files:

```sh
python -c 'import runpy; runpy.run_path("../../scripts/kits.py")["write_files"](__import__("pathlib").Path("."))'
python ../../scripts/kits.py check
```

Run `pilot/test_*.py` with the same core on `PYTHONPATH` and
`CRUXIBLE_PROVIDERS_CHECKOUT` set. `pilot/test_cli_gate.py` drives the committed
directory on a real daemon through the public CLI (`CRUXIBLE_KIT_E2E=1
CRUXIBLE_BIN=$(which cruxible)`; it installs providers, so it needs the
package index). `test_start_gate.py` exercises production kit
build and a fresh consumer install of the actual committed directory, including
its guidance body and exported template. Other pilot gates test the dependency
loop and the SARIF/audit extension using recorded bytes; `test_pilot_gate.py` and
`test_findings_gate.py` also check that each thin EXTRACT node resolves through
its kind's layout to the full spec it replaced (`pilot/fixtures/extracts/`).
`python pilot/template.py --check` checks the committed template. Changing its
settlement authority requires a separate maintainer ruling.
