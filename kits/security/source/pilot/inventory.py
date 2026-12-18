"""The security kit's inventory: SBOM import, the occurrence pair and the judgment pairs (D-R37).

Everything is in the Procedure template form (D-R37): read -> fetch ->
derive* -> extract -> claims, with filter/dedupe narrowing and inbox egress.

The model (D-R43, D-R46): a plain relationship is a link; a relationship with
facts of its own is a pair Subject keyed by its ends.

- ``security.component`` is a global package release, keyed by its purl.
- ``security.occurrence`` (inventory, component) is the component's place in
  one inventory. Its ``scope`` (CycloneDX's scope, default ``required``) is
  the membership fact (R3): live while the inventory's SBOM lists the
  component, retired when it no longer does. The occurrence itself stays as
  history, and a relisted component lands on it again.
- ``security.exposure`` (component, vulnerability) holds a package-level VEX
  justification (``vulnerable_code_not_present``), stated beside the global
  "affected_by none of V"; ``security.app_exposure`` (occurrence,
  vulnerability) holds the four app-level ones, for one inventory only (R4),
  and the agent's ``verdict``: ``affected`` (the vulnerable code is reachable
  here) or ``not_affected`` beside a justification. Both pairs are created only
  by an agent's judgment write (``triage.py``).

- ``security.sbom-import`` reads a CycloneDX JSON SBOM through core's builtin
  ``workspace.file`` (one Capture per file); the pure derive ``sbom.components``
  (security-osv-provider) emits the inventory as a header (the SBOM's own
  ``metadata.component`` purl, K-B1-5, K-B1-G1, or, without one, the file path
  plus ``warning: sbom_unnamed``) and one record per component with its scope.
  The claims step's row is the occurrence: both ends are nested templates
  created if absent, so one run creates the inventory, its components and
  their occurrences, ends first, and writes each occurrence's ``scope``.
  ``expect: {by: inventory, ends: [header]}`` judges absence by the inventory
  alone: core finds the inventory's current occurrences from its pair index,
  and a component the complete SBOM no longer lists has its scope retired
  (``when_absent: mirror``) with the complete read as its witness. One
  Procedure; one Line per SBOM file, naming nothing about the SBOM but its path.
- ``security.component.affected_by`` is OSV's word (K-B1-3): the vulnerabilities
  OSV lists for the exact purl@version (``osv.py``). An agent's package-level
  not_affected judgment is the declared inverse on its unit, "none of V"
  (K-B2-J1), with its typed VEX reason on the exposure pair.
- Applicability is a Query join (K-B1-2): vulnerability <- component.affected_by
  <- an occurrence holding a scope -> inventory.

Distro coverage (K-B1-6): OSV's distro ecosystems (Debian, Ubuntu, Alpine, the
RPM distributions) are keyed by SOURCE package name, while an SBOM lists
binary packages (libc6, libssl3). The OSV query leaves any distro component it
cannot match by source-package name out of its ``queried`` list: such a
component reads "not checked" (no affected_by, never clean), and absence never
retires its Claims. Post-v1: map binary to source packages (syft sourceName,
or a distro name table).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from cruxible_client.contracts.authoring.inputs import ProcedureInput
from cruxible_core.claims.claim_type_inputs import ClaimTypeInputRecord, lower_claim_type_input

from capabilities import SBOM_COMPONENTS as SBOM_COMPONENTS_CAPABILITY
from capabilities import WORKSPACE_FILE as WORKSPACE_FILE_CAPABILITY
from capabilities import capability, pinned_layout
from definitions import VULN, params_contract, params_contract_members, refs

INVENTORY = "security.inventory"
COMPONENT = "security.component"
#: The pair (inventory, component): a component's place in one inventory (R3).
OCCURRENCE = "security.occurrence"
#: The pair (component, vulnerability): a package-level judgment (R4).
EXPOSURE = "security.exposure"
#: The pair (occurrence, vulnerability): an app-level judgment, one inventory (R4).
APP_EXPOSURE = "security.app_exposure"
SBOM_KIND = "security.cyclonedx-sbom"
#: The derived Capture sbom.components emits (D-R37 derive; c5: the kit declares it).
SBOM_COMPONENTS_KIND = "security.sbom-components"
#: The derived Capture osv.match emits.
OSV_MATCH_KIND = "security.osv-matches"
SBOM_SOURCE = "cyclonedx.sbom"
OSV_SOURCE = "osv.dev.query"
SBOM_ROW = "security.sbom-component"
#: One inventory's current components (its occurrences holding a scope).
INVENTORY_COMPONENTS = "security.inventory_components"
INVENTORY_COMPONENT_ROW = "security.inventory-component"
SBOM_PROCEDURE = "security.sbom-import"
SBOM_LINE = "security.sbom-import"
WORKSPACE_FILE = "cruxible-builtin#workspace.file"
#: The kit's dependency-plane provider (sbom.components, osv.query, osv.match).
DEPENDENCY_PROVIDER = "security-osv-provider"
SBOM_COMPONENTS = f"{DEPENDENCY_PROVIDER}#sbom.components"
SCOPE = OCCURRENCE + ".scope"
#: The OSV package a distro occurrence is asked as (``ECOSYSTEM|NAME|VERSION``).
OSV_PACKAGE = OCCURRENCE + ".osv_package"
#: CycloneDX's component scopes; ``required`` is the specification's default.
SCOPES = ("required", "optional", "excluded")
#: The VEX justification a package-level judgment states (R4): the vulnerable
#: code is not in the package at all, so it holds for every inventory.
PACKAGE_JUSTIFICATIONS = ("vulnerable_code_not_present",)
#: The VEX justifications an app-level judgment states (R4): they depend on how
#: one inventory uses the component.
APP_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
#: An agent's app-level verdict: ``affected`` alone (reachable here), or
#: ``not_affected`` with one of the app-level justifications.
APP_VERDICTS = ("affected", "not_affected")
#: Each pair kind's parts, in key order: (part, end kind).
PAIR_PARTS: dict[str, tuple[tuple[str, str], ...]] = {
    OCCURRENCE: (("inventory", INVENTORY), ("component", COMPONENT)),
    EXPOSURE: (("component", COMPONENT), ("vulnerability", VULN)),
    APP_EXPOSURE: (("occurrence", OCCURRENCE), ("vulnerability", VULN)),
}

#: ``min_len: 1``: the path is sent as workspace.file@1's ``relative_path``, which is
#: never empty, and a slot's request is typed against its capability.
_PATH = 'string{min_len: 1, max_len: 256, pattern: "^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,255}$"}'
_SOURCE = 'string{pattern: "^[a-z][a-z0-9_.-]{0,255}$"}'
_INVENTORY_ID = "string{min_len: 1, max_len: 256}"


# -- 1. CaptureKinds ------------------------------------------------------------------


def _json_kind(
    name: str,
    *,
    shape: str,
    grade: str,
    max_bytes: int,
    depth: int,
    records: int,
    layout: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "shape": shape,
        "grade": grade,
        "retention": "P400D",
        "erasable": False,
        "max_bytes": max_bytes,
        "selector_privacy": "direct_allowed",
        "decoding": {
            "format": "json",
            "encoding": "identity",
            "limits": {"decoded_bytes": max_bytes, "depth": depth, "records": records},
        },
        **({} if layout is None else {"layout": pinned_layout(layout)}),
    }


#: The derived SBOM document sbom.components emits (security.sbom.components@1's
#: result): the inventory as a header, one record per distinct purl, and ``count``,
#: every component the SBOM lists (unidentified ones included).
SBOM_COMPONENTS_LAYOUT: dict[str, Any] = {
    "header": {"inventory": {"at": "/inventory", "type": _INVENTORY_ID}},
    "records": {
        "components": {
            "at": "/components/*",
            "key": {"purl": {"at": "purl", "type": f"key_part<{COMPONENT}:purl>"}},
            "row": f"{SBOM_ROW}@2",
            "fields": {
                "name": {"at": "name", "presence": "optional"},
                "scope": {"at": "scope", "canonicalize": "claim_type"},
                "named_by": {"at": "named_by"},
                "warning": {"at": "warning", "presence": "optional"},
                "osv_package": {"at": "osv_package", "presence": "optional"},
            },
            "count_at": "/count",
        }
    },
}
#: The derived OSV match document osv.match emits (security.osv.match@1's result):
#: ``queried`` (the components OSV answered in full), the (component, CVE) pairs
#: counted by ``/count``, the components left unchecked with why, and the
#: advisories that name no CVE yet (``unkeyed``: component and advisory id) with
#: their one-record summary (``unkeyed_summary``: count, sample and set digest,
#: which the OSV unkeyed Line posts to its inbox).
OSV_MATCHES_LAYOUT: dict[str, Any] = {
    "header": {
        "queried": {"at": "/queried", "type": "list<string{max_len: 256}>{max_items: 20000}"}
    },
    "records": {
        "affected": {
            "at": "/affected/*",
            "key": {
                "purl": {"at": "purl", "type": f"key_part<{COMPONENT}:purl>"},
                "cve_id": {"at": "cve_id", "type": f"key_part<{VULN}:cve_id>"},
            },
            "row": "security.osv-affected@2",
            "fields": {"osv_id": {"at": "osv_id"}, "fixed_versions": {"at": "fixed_versions"}},
            "count_at": "/count",
        },
        "not_checked": {
            "at": "/not_checked/*",
            "key": {"purl": {"at": "purl", "type": f"key_part<{COMPONENT}:purl>"}},
            "row": "security.osv-not-checked@1",
            "fields": {"reason": {"at": "reason"}},
        },
        # No key: one component may have several advisories with no CVE alias.
        "unkeyed": {
            "at": "/unkeyed/*",
            "row": "security.osv-unkeyed-record@1",
            "fields": {"purl": {"at": "purl"}, "osv_id": {"at": "osv_id"}},
        },
        # None when there are no unkeyed pairs, else one record.
        "unkeyed_summary": {
            "at": "/unkeyed_summary/*",
            "row": "security.osv-unkeyed-summary@1",
            "fields": {
                "count": {"at": "count"},
                "sample": {"at": "sample"},
                "set_digest": {"at": "set_digest"},
            },
        },
    },
}


def capture_kinds() -> dict[str, dict[str, Any]]:
    """The SBOM file's kind (the file's bytes verbatim, decoded as JSON) and the two
    derived kinds the dependency plane emits (sbom.components, osv.match).

    A derived kind takes the ``http_response`` shape: a provider derive returns
    its document as external Capture wire under the Line's logical source.
    Cruxible 0.8.1 also commits a pure operation's output into a ``procedure_output``
    kind (CAS-only), but the kit keeps these kinds as they were, so a 0.8.1 build of
    the derives writes byte-identical documents under the same CaptureKinds and
    absence keeps binding to each Line's logical source. Both derived kinds declare
    their layout, the shape the capability promises and every operation serving it
    carries.
    """

    return {
        SBOM_KIND: _json_kind(
            SBOM_KIND,
            shape="http_response",
            grade="observed",
            max_bytes=1024 * 1024,
            depth=32,
            records=20_000,
        ),
        SBOM_COMPONENTS_KIND: _json_kind(
            SBOM_COMPONENTS_KIND,
            shape="http_response",
            grade="derived",
            max_bytes=4 * 1024 * 1024,
            depth=8,
            records=20_000,
            layout=SBOM_COMPONENTS_LAYOUT,
        ),
        OSV_MATCH_KIND: _json_kind(
            OSV_MATCH_KIND,
            shape="http_response",
            grade="derived",
            max_bytes=4 * 1024 * 1024,
            depth=16,
            records=100_000,
            layout=OSV_MATCHES_LAYOUT,
        ),
    }


# -- 2. Vocabulary ----------------------------------------------------------------------


def _rule(rule_id: str, roles: Sequence[str], kind: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "claim_roles": list(roles),
        "capture_contracts": [kind],
        "admission": "direct",
        "subject_binding": "exact_claim_subject",
    }


SELF_SOURCE = "cruxible.coordinator-self-source-v1"
_MANY = {"cardinality": "many", "eligible_verdicts": ["supported"], "selector": "all"}

_PART_DESCRIPTIONS = {
    (OCCURRENCE, "inventory"): "The inventory this occurrence is in; a key part.",
    (OCCURRENCE, "component"): "The component this occurrence places in its inventory; a key part.",
    (EXPOSURE, "component"): "The component (package release) judged; a key part.",
    (EXPOSURE, "vulnerability"): "The vulnerability judged; a key part.",
    (APP_EXPOSURE, "occurrence"): "The occurrence (one inventory's component) judged; a key part.",
    (APP_EXPOSURE, "vulnerability"): "The vulnerability judged; a key part.",
}


def _key_part(pair: str, part: str, end: str) -> dict[str, Any]:
    """A Subject-valued key part: one end of a pair, frozen for the pair's life."""

    return {
        "predicate": f"{pair}.{part}",
        "allowed_subject_kinds": [pair],
        "cardinality": "one",
        "value": {"kind": "subject", "subject_kinds": [end]},
        "description": _PART_DESCRIPTIONS[(pair, part)],
    }


def _judgment(
    pair: str, field: str, members: Sequence[str], description: str, **more: Any
) -> dict[str, Any]:
    """An agent's judgment on a judgment pair: normative, never a Mandate's (no Line
    writes it). It cites the code read (a catalogued workspace file or a section of
    one) or the agent's own words."""

    return {
        "predicate": f"{pair}.{field}",
        "allowed_subject_kinds": [pair],
        "cardinality": "one",
        "value": {"kind": "enum", "members": list(members)},
        "description": description,
        **more,
        "permitted_roles": ["normative"],
        "default_role": "normative",
        "evidence_requirement": "self",
        "revision_evidence": "replace",
        # No rules stated: the core's default admits the cited code (a workspace file
        # or section citation) or own words, so a judgment citing code drifts with it.
    }


def claim_type_records() -> list[dict[str, Any]]:
    return [
        {
            "predicate": INVENTORY + ".inventory_id",
            "allowed_subject_kinds": [INVENTORY],
            "cardinality": "one",
            "value": {"kind": "string", "max_len": 256},
            "description": "What one SBOM describes, named by its metadata.component purl "
            "(or, without one, by the SBOM's workspace path); the inventory's key.",
        },
        {
            "predicate": COMPONENT + ".purl",
            "allowed_subject_kinds": [COMPONENT],
            "cardinality": "one",
            "value": {"kind": "string", "max_len": 256},
            "description": "The component's package URL with its version (qualifiers dropped); "
            "the component's key.",
        },
        {
            "predicate": COMPONENT + ".affected_by",
            "allowed_subject_kinds": [COMPONENT],
            "cardinality": "many",
            "value": {"kind": "subject", "subject_kinds": [VULN]},
            "description": "A vulnerability OSV lists for the component's exact purl@version "
            "(OSV's own version matching). None of V is an agent's package-level not_affected "
            "judgment (normative, own words), which OSV cannot override.",
            "permitted_roles": ["normative", "observation"],
            "default_role": "observation",
            "evidence_requirement": "self",
            "revision_evidence": "replace",
            "evidence_admission_policy": {
                "rules": [
                    _rule("osv", ["observation"], OSV_MATCH_KIND),
                    _rule("self", ["normative"], SELF_SOURCE),
                ]
            },
            "resolution_policy": _MANY,
            # K-B2-J1: "affected_by none of V" is the judgment, on V's own unit.
            "inverse": {"key": {"kind": "object"}, "evidence_rules": ["self"]},
        },
        *(_key_part(pair, part, end) for pair, parts in PAIR_PARTS.items() for part, end in parts),
        {
            "predicate": SCOPE,
            "allowed_subject_kinds": [OCCURRENCE],
            "cardinality": "one",
            "value": {"kind": "enum", "members": list(SCOPES)},
            "description": "The component's CycloneDX scope in this inventory's SBOM (required "
            "when the SBOM states none). The membership fact: live while the SBOM lists the "
            "component, retired when it no longer does.",
            "permitted_roles": ["observation"],
            "default_role": "observation",
            "evidence_requirement": "captured",
            "revision_evidence": "replace",
            "evidence_admission_policy": {
                "rules": [_rule("sbom", ["observation"], SBOM_COMPONENTS_KIND)]
            },
        },
        {
            "predicate": OSV_PACKAGE,
            "allowed_subject_kinds": [OCCURRENCE],
            "cardinality": "one",
            "value": {"kind": "string", "max_len": 256},
            "description": "The OSV package this inventory's distro package (deb, rpm, apk) is "
            "asked as, ECOSYSTEM|NAME|VERSION (Debian:12|glibc|2.36-9+deb12u7): OSV keys "
            "distro ecosystems by release and source package, which the SBOM states (the purl's "
            "distro and upstream qualifiers, Syft or Trivy properties, SPDX sourceInfo) and the "
            "component's purl key drops. Absent when the SBOM states neither: the component "
            "then reads not checked, never clean.",
            "permitted_roles": ["observation"],
            "default_role": "observation",
            "evidence_requirement": "captured",
            "revision_evidence": "replace",
            "evidence_admission_policy": {
                "rules": [_rule("sbom", ["observation"], SBOM_COMPONENTS_KIND)]
            },
        },
        _judgment(
            EXPOSURE,
            "justification",
            PACKAGE_JUSTIFICATIONS,
            "The VEX justification of an agent's package-level not_affected judgment, stated "
            "with affected_by none of the vulnerability on the component: the vulnerable code "
            "is not in this package release, for every inventory.",
        ),
        _judgment(
            APP_EXPOSURE,
            "justification",
            APP_JUSTIFICATIONS,
            "The VEX justification of an agent's app-level not_affected judgment: why this "
            "inventory's use of the component is not affected. It silences this occurrence "
            "only and never states the global none. A justification is the not_affected "
            "judgment; beside a verdict of affected it is no judgment.",
        ),
        _judgment(
            APP_EXPOSURE,
            "verdict",
            APP_VERDICTS,
            "An agent's verdict on this inventory's exposure. affected stands alone, with no "
            "justification, and cites the reachability evidence (the code that reaches the "
            "vulnerable function). not_affected goes with a justification, which alone also "
            "means not_affected. A verdict of affected beside a justification is no judgment: "
            "the pair stays in the worklists. Never settled by a Mandate.",
            member_descriptions=[
                {
                    "member": "affected",
                    "description": "The vulnerable code is reachable here: remediate or "
                    "escalate. No justification.",
                },
                {
                    "member": "not_affected",
                    "description": "Not reachable here, for the reason the pair's "
                    "justification states.",
                },
            ],
        ),
    ]


def claim_types() -> list[Any]:
    return [
        lower_claim_type_input(ClaimTypeInputRecord.model_validate(record), tree={})
        for record in claim_type_records()
    ]


_KIND_DESCRIPTIONS = {
    OCCURRENCE: "A component's place in one inventory, keyed by (inventory, component); its "
    "scope is the membership fact.",
    EXPOSURE: "A (component, vulnerability) pair an agent judged at package level, keyed by "
    "its ends.",
    APP_EXPOSURE: "An (occurrence, vulnerability) pair an agent judged for one inventory, "
    "keyed by its ends.",
}


def subject_kind_members() -> list[dict[str, Any]]:
    """The inventory, the component and the three pair kinds (each ``unique``, R6)."""

    return [
        {
            "kind": "subject_kind",
            "name": INVENTORY,
            "description": "What one SBOM describes (an application, an image, an environment).",
            "keys": [INVENTORY + ".inventory_id"],
        },
        {
            "kind": "subject_kind",
            "name": COMPONENT,
            "description": "One package release, named by its purl@version (R1, R12).",
            "keys": [COMPONENT + ".purl"],
            "normalizers": {
                COMPONENT + ".purl": {
                    "normalizer": "purl-type",
                    "version": 1,
                    "identity": "package",
                }
            },
        },
        *(
            {
                "kind": "subject_kind",
                "name": pair,
                "description": _KIND_DESCRIPTIONS[pair],
                "keys": [f"{pair}.{part}" for part, _end in parts],
                "uniqueness": "unique",
            }
            for pair, parts in PAIR_PARTS.items()
        ),
    ]


#: An inventory's current components: its occurrences holding a visible scope,
#: found from the pair index by that one end (S4), so the read costs this
#: inventory's current occurrences, never another inventory's or history.
INVENTORY_COMPONENTS_SPEC: dict[str, Any] = {
    "query": INVENTORY_COMPONENTS,
    "description": "One inventory's current components: each occurrence holding a scope, "
    "with the component's purl and its scope.",
    "params": {"inventory": "subject"},
    "from": {"i": f"{INVENTORY} = $inventory"},
    "hops": [
        {"o": f"{OCCURRENCE}{{inventory: i}}! with scope"},
        {"c": f"o.{OCCURRENCE}.component!: {COMPONENT}"},
    ],
    "row": f"{INVENTORY_COMPONENT_ROW}@1",
    "fields": [{"occurrence": "o.subject_id"}, "c.purl", "o.scope"],
    "order": ["c.purl"],
}


def vocabulary_members() -> list[dict[str, Any]]:
    """The row Contracts, the ClaimTypes, the SubjectKinds and the inventory Query."""

    return [
        {
            "kind": "contract",
            "name": SBOM_ROW,
            "version": 1,
            "description": "One component an SBOM lists, with its scope.",
            "fields": {
                "name": "string{max_len: 256}?",
                "scope": f"enum_of {SCOPE}",
                "named_by": "enum[metadata_component, file_path]",
                "warning": "enum[sbom_unnamed]?",
            },
        },
        # Version 2 adds a distro package's OSV source package; version 1 stays as its
        # predecessor.
        {
            "kind": "contract",
            "name": SBOM_ROW,
            "version": 2,
            "description": "One component an SBOM lists, with its scope, and for a distro "
            "package (deb, rpm, apk) the OSV package it is asked as when the SBOM states its "
            "release and source package.",
            "fields": {
                "name": "string{max_len: 256}?",
                "scope": f"enum_of {SCOPE}",
                "named_by": "enum[metadata_component, file_path]",
                "warning": "enum[sbom_unnamed]?",
                "osv_package": {
                    "type": "string{min_len: 5, max_len: 256}?",
                    "description": "ECOSYSTEM|NAME|VERSION: the OSV ecosystem (Debian:12, "
                    "Alpine:v3.19, Red Hat, ...), the source package and its version; absent "
                    "for a non-distro component or one whose release or source the SBOM does "
                    "not state.",
                },
            },
        },
        *(
            {"kind": "claim_type", "claim_type": t.model_dump(mode="json", by_alias=True)}
            for t in claim_types()
        ),
        *subject_kind_members(),
        {
            "kind": "contract",
            "name": INVENTORY_COMPONENT_ROW,
            "version": 1,
            "description": "One current component of an inventory: its occurrence, purl and scope.",
            "fields": {
                "occurrence": "string",
                "purl": "string{max_len: 256}",
                "scope": f"enum_of {SCOPE}",
            },
        },
        {"kind": "query_definition", "query_definition": INVENTORY_COMPONENTS_SPEC},
        *params_contract_members(SBOM_PROCEDURE, *SBOM_PARAMS),
        {
            "kind": "contract",
            "name": f"{SBOM_PROCEDURE}.params",
            "version": 3,
            "description": SBOM_PARAMS_V3[0],
            "fields": {
                field: {"type": spelling, "description": text}
                for field, (spelling, text) in SBOM_PARAMS_V3[1].items()
            },
        },
    ]


# -- 3. Procedure ----------------------------------------------------------------------


_SLOTS = {
    "read": {"capability": capability(WORKSPACE_FILE_CAPABILITY)},
    "derive": {"capability": capability(SBOM_COMPONENTS_CAPABILITY)},
}
_CAPS = {
    "wall_clock": "PT2M",
    "provider_calls": 2,
    "capture_bytes": 8 * 1024 * 1024,
    "items": 40_000,
    "read_rows": 20_000,
    "repeat_attempts": 1,
}
#: What a Line on security.sbom-import supplies, as its params Contract says it.
SBOM_PARAMS = (
    "What a Line on security.sbom-import reads: one SBOM file in the workspace and the "
    "source label it is recorded under; one Line per SBOM file. Each component's "
    "occurrence takes the CycloneDX scope the SBOM states (required when it states none). "
    "A scope other than required, optional or excluded is refused for that component, "
    "which keeps the scope it held; a purl listed twice with two scopes writes nothing "
    "for that purl.",
    {
        "relative_path": (
            _PATH,
            "Workspace-relative path of one CycloneDX JSON SBOM (bomFormat CycloneDX; "
            "tested with spec 1.6): at most 1 MiB and 20000 components, nested at most 16 "
            "levels deep. The root component's purl (metadata.component.purl) names the "
            "inventory; without one, the inventory is named by this path, so moving the "
            "file starts a new inventory. Every component needs a purl: one without is "
            "counted but not imported, and the run then retires nothing. A generator for "
            "the project's ecosystem writes the file (cyclonedx-py, syft, cdxgen); "
            "Cruxible does not.",
        ),
        "logical_source": (
            _SOURCE,
            "Source label the SBOM Capture and its derived component list are recorded "
            "under, lowercase (the template uses cyclonedx.sbom.app). Give each SBOM Line "
            "its own; evidence requirements and landing Triggers can name it.",
        ),
    },
)
#: Version 3 of security.sbom-import.params (adds SPDX 2.2/2.3 JSON and distro osv_package
#: descriptions while keeping version 1 and version 2 unchanged as predecessors).
SBOM_PARAMS_V3 = (
    "What a Line on security.sbom-import reads: one SBOM file in the workspace "
    "(CycloneDX JSON or SPDX 2.2/2.3 JSON, detected by content) and the source label it "
    "is recorded under; one Line per SBOM file. Each component's occurrence takes the "
    "scope the SBOM states (CycloneDX scope, or SPDX relationships; required when none is "
    "stated) and, for container distro packages with a stated release and source package, "
    "its osv_package. A scope other than required, optional or excluded is refused for "
    "that component, which keeps the scope it held; a purl listed twice with two scopes "
    "writes nothing for that purl.",
    {
        "relative_path": (
            _PATH,
            "Workspace-relative path of one CycloneDX JSON SBOM (bomFormat CycloneDX; "
            "tested with spec 1.6) or SPDX 2.2/2.3 JSON SBOM (spdxVersion SPDX-2.2 or "
            "SPDX-2.3; e.g. GitHub dependency-graph export, syft -o spdx-json, trivy "
            "--format spdx-json), detected by content: at most 1 MiB and 20000 components "
            "(CycloneDX nested at most 16 levels deep). The root component's purl "
            "(CycloneDX metadata.component.purl or SPDX described package's purl) names "
            "the inventory; without one, the inventory is named by this path, so moving "
            "the file starts a new inventory. Every component needs a purl: one without "
            "is counted but not imported, and the run then retires nothing. A generator "
            "for the project's ecosystem writes the file (cyclonedx-py, syft, cdxgen, "
            "trivy); Cruxible does not.",
        ),
        "logical_source": (
            _SOURCE,
            "Source label the SBOM Capture and its derived component list are recorded "
            "under, lowercase (the template uses cyclonedx.sbom.app). Give each SBOM Line "
            "its own; evidence requirements and landing Triggers can name it.",
        ),
    },
)
_PATH_REF = "$params.relative_path"
_INVENTORY_REF = "$steps.listed.header.inventory"


def sbom_spec() -> dict[str, Any]:
    """``security.sbom-import``: each listed component's occurrence in the SBOM's inventory.

    fetch (workspace.file) -> derive (sbom.components: the inventory as a
    header, one record per component with its scope) -> extract
    ``/components/*`` -> claims: the occurrence (inventory, component), both
    ends created by key if absent, and its ``scope``. Absence is judged by the
    inventory (``expect: {by: inventory}``): a component the complete SBOM no
    longer lists has its occurrence's scope retired (``when_absent: mirror``).
    """

    return refs(
        {
            "procedure": SBOM_PROCEDURE,
            "description": "Read one CycloneDX or SPDX 2.x JSON SBOM from the workspace and "
            "write each component's occurrence in the inventory it describes, with its scope "
            "(and, for a distro package, the OSV source package it is asked as); a component "
            "the SBOM no longer lists has its scope retired.",
            "input": {},
            "output": {},
            "parameter_contract": f"{SBOM_PROCEDURE}.params@3",
            "slots": _SLOTS,
            "hard_caps": _CAPS,
            "steps": [
                {
                    "call": "sbom",
                    "slot": "read",
                    "captures": {"capture": SBOM_KIND},
                    "input": {
                        "logical_source": "$params.logical_source",
                        "relative_path": _PATH_REF,
                    },
                },
                {
                    "call": "derived",
                    "slot": "derive",
                    "captures": {"document": SBOM_COMPONENTS_KIND},
                    "input": {
                        "sbom": "$steps.sbom.capture",
                        "relative_path": _PATH_REF,
                        "logical_source": "$params.logical_source",
                    },
                },
                {
                    "extract": "listed",
                    "capture": "$steps.derived.document",
                    "records": "components",
                    "header": ["inventory"],
                },
                {
                    "id": "write",
                    "for_each": "$steps.listed.records",
                    "subject": {
                        "kind": OCCURRENCE,
                        "key": {
                            "inventory": {
                                "kind": INVENTORY,
                                "key": {"inventory_id": _INVENTORY_REF},
                                "create": "if_absent",
                            },
                            "component": {
                                "kind": COMPONENT,
                                "key": {"purl": "$item.key.purl"},
                                "create": "if_absent",
                            },
                        },
                        "create": "if_absent",
                    },
                    # Absence by one end: this inventory's current occurrences.
                    "expect": {"by": "inventory", "ends": [_INVENTORY_REF]},
                    "claims": [
                        {
                            "type": SCOPE,
                            "value": "$item.fields.scope",
                            "when_absent": "mirror",
                            "rationale": "The SBOM at {$params.relative_path} lists "
                            "{$item.key.purl} with scope {$item.fields.scope} (inventory "
                            "{$steps.listed.header.inventory}, named by "
                            "{$item.fields.named_by}).",
                        },
                        {
                            "type": OSV_PACKAGE,
                            "value": "$item.fields.osv_package",
                            "when_absent": "mirror",
                            "rationale": "The SBOM at {$params.relative_path} states the "
                            "source package OSV is asked by for {$item.key.purl}.",
                        },
                    ],
                },
            ],
        }
    )


def procedure_members() -> list[dict[str, Any]]:
    members = [{"kind": "procedure", "spec": sbom_spec()}]
    for member in members:
        ProcedureInput.model_validate(member)
    return members


# -- 4. Automation ----------------------------------------------------------------------

#: The Subjects the import creates by key: the occurrence and, as its nested key
#: ends, the inventory and the component (core 0.8.1 counts nested ``create:
#: if_absent`` ends under a creating spec, so an observation grant may name them).
SBOM_CREATES = (COMPONENT, INVENTORY, OCCURRENCE)


#: The findings an SBOM import Line routes to its inbox (D-R10). Not
#: ``claim_not_in_source``: a finding of the run report only (another logical
#: source's scope on a candidate occurrence, D-R18).
SBOM_FINDINGS = ("extract_refused", "duplicate_key", "incomplete_source", "slot_contested")


def sbom_line_name(suffix: str) -> str:
    return f"{SBOM_LINE}.{suffix}"


def sbom_automation(
    sboms: Sequence[tuple[str, str]],
    *,
    now: datetime | None = None,
    findings: Sequence[str] = SBOM_FINDINGS,
) -> list[dict[str, Any]]:
    """One Line per SBOM file, (line suffix, workspace path) each. The Line names
    only the file: the inventory comes from the SBOM itself (K-B1-G1).

    Each SBOM's Line reads under its own logical source (``cyclonedx.sbom.<suffix>``)
    and judges absence by its own inventory only, so dropping a component from
    one SBOM never touches its occurrence in another inventory. (``workspace.file``
    reads one path, and a Line run takes no per-run input before R-ON5, so one
    Line per file is the v1 form; D-R41 globs are optional.)

    Every ClaimType the import writes (``scope``, ``osv_package``) is observation-only,
    so the settle grant is the one ``scope: observations`` grant: core lowers it to
    exactly those ClaimTypes, pinned at their digests, and ``subject_creation`` names
    the inventory, its components and their occurrences (``SBOM_CREATES``). ``now``
    dates the Mandates; without it they run for ``MANDATE_SPAN`` from submission.
    """

    from definitions import mandate_window, observation_grant

    members: list[dict[str, Any]] = []
    for suffix, path in sboms:
        line = sbom_line_name(suffix)
        members += [
            {
                "kind": "line",
                "name": line,
                "procedure_name": SBOM_PROCEDURE,
                "bindings": {"read": WORKSPACE_FILE, "derive": SBOM_COMPONENTS},
                "parameters": {"relative_path": path, "logical_source": f"{SBOM_SOURCE}.{suffix}"},
                "acquisition": {},
                "findings": {"inbox": list(findings)},
                "max_authority": "settle",
            },
            {
                "kind": "procedure_mandate",
                "name": line + "-propose",
                "line_name": line,
                "grants": "propose",
                "namespace": ["claims", "subjects"],
                **mandate_window(now),
            },
            observation_grant(line, now=now, subject_creation=SBOM_CREATES),
        ]
    return members
