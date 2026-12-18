"""60-second session-handoff demo for the project-state kit.

Demonstrates why governed typed state beats plain Markdown/CLAUDE.md across
multiple coding-agent sessions:

  1. `--seed` (Session 1): writes ARCHITECTURE.md, records a ratified decision
     citing that exact passage, and records two roadmap items:
       - `connection-pool-tuning`, pinned `based_on` the database decision
       - `dark-mode-toggle`, unrelated to the database decision
  2. `--edit-doc` (Between sessions): edits the cited line in ARCHITECTURE.md
     so `cruxible next` surfaces `citation_drifted` on the decision.
  3. `--supersede` (Session 2): updates the database decision to `superseded`
     citing the new line, so `cruxible next` surfaces `claim_dependency_stale`
     ONLY on `connection-pool-tuning`, leaving `dark-mode-toggle` untouched.

Run inside an initialized repository with `project-state` installed:
    cruxible python demo_handoff.py --seed
    cruxible python demo_handoff.py --edit-doc
    cruxible next
    cruxible python demo_handoff.py --supersede
    cruxible next
"""

from __future__ import annotations

import argparse
from pathlib import Path

from cruxible_client import Cruxible, Ref, cite
from schema import Decision, RoadmapItem, Track

ARCH_FILE = Path("ARCHITECTURE.md")

ARCH_V1 = """# Architecture

## Database

We chose PostgreSQL 16 over SQLite for the API service so multiple workers
can write concurrently with ACID transactions and native JSONB indexes.
"""

ARCH_V2 = """# Architecture

## Database

We migrated the API service to SQLite with Litestream to cut infrastructure cost.
"""

DB_SECTION = cite("ARCHITECTURE.md", section=("Architecture", "Database"))


def seed() -> None:
    ARCH_FILE.write_text(ARCH_V1, encoding="utf-8")
    with Cruxible.connect() as cx:
        with cx.tx(because="Record the database decision and initial roadmap.") as tx:
            tx.put(Track(slug="core-v1", status="open"))
            decision = tx.put(
                Decision(
                    slug="primary-database",
                    standing="ratified",
                    ruling="PostgreSQL 16 (concurrent multi-worker writes, JSONB)",
                ),
                cite=DB_SECTION,
            )
            tx.put(
                RoadmapItem(
                    slug="connection-pool-tuning",
                    task_title="Tune Postgres connection pool size and idle timeout",
                    adoption_state="adopted",
                    implementation_state="partial",
                    completion_criterion="p99 query latency under 20ms at 500 concurrent connections.",
                ),
                based_on=[(decision, "standing"), (decision, "ruling")],
            )
            tx.put(
                RoadmapItem(
                    slug="dark-mode-toggle",
                    task_title="Add dark mode toggle in user settings",
                    adoption_state="adopted",
                    implementation_state="not_started",
                    completion_criterion="Setting persists across reloads.",
                )
            )
        assert tx.receipt is not None
        print(f"Database decision and two roadmap items: {tx.receipt.status}.")


def edit_doc() -> None:
    ARCH_FILE.write_text(ARCH_V2, encoding="utf-8")
    print("Updated ARCHITECTURE.md#Database to SQLite with Litestream.")


def supersede() -> None:
    if not ARCH_FILE.exists() or ARCH_FILE.read_text(encoding="utf-8") != ARCH_V2:
        edit_doc()
    with Cruxible.connect() as cx:
        with cx.tx(because="Supersede the PostgreSQL decision after migration.") as tx:
            tx.update(
                Ref(Decision, "primary-database"),
                standing="superseded",
                ruling="Migrated from PostgreSQL 16 to SQLite with Litestream.",
                cite=DB_SECTION,
            )
        assert tx.receipt is not None
        print(
            f"Decision update: {tx.receipt.status}. Run `cruxible next` to see affected items."
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Project-state 60-second session handoff demo."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--seed",
        action="store_true",
        help="Session 1: seed decision and two roadmap items",
    )
    group.add_argument(
        "--edit-doc", action="store_true", help="Edit the cited line in ARCHITECTURE.md"
    )
    group.add_argument(
        "--supersede",
        action="store_true",
        help="Session 2: supersede the database decision",
    )
    args = parser.parse_args()

    if args.seed:
        seed()
    elif args.edit_doc:
        edit_doc()
    elif args.supersede:
        supersede()


if __name__ == "__main__":
    main()
