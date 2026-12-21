#!/usr/bin/env python3
"""Generate the Phase 0 baseline check inventory from the live registry.

This is the roadmap's M1 deliverable: a machine-readable catalog of the current
checks, with each check classified for the defensive, read-only product
boundary. It reads the registered check classes and the finding identifiers
emitted by each check module, so the inventory cannot drift from the code
without this file being regenerated.

Usage (from the repo root):

    PYTHONPATH=src python3 tools/build_inventory.py

Writes:
    schemas/check-catalog.json   machine-readable catalog
    docs/check-inventory.md      human-readable baseline inventory
"""
from __future__ import annotations

import json
import pathlib
import re

import escapewatch.runner  # noqa: F401  (triggers check registration)
from escapewatch import __version__, SCHEMA_VERSION
from escapewatch.checks.base import CheckRegistry
from escapewatch.models import Category

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKS_DIR = ROOT / "src" / "escapewatch" / "checks"

# Category -> finding-id prefix.
PREFIX = {
    Category.PRIVILEGES: "EW-PRIV",
    Category.FILESYSTEM: "EW-FS",
    Category.NAMESPACES: "EW-NS",
    Category.KUBERNETES: "EW-K8S",
    Category.CLOUD: "EW-CLOUD",
    Category.SOCKETS: "EW-SOCK",
    Category.SECRETS: "EW-SECRET",
    Category.RUNTIME: "EW-RT",
    Category.KERNEL: "EW-KERN",
    Category.CHAIN: "EW-CHAIN",
}

# Phase 0 disposition against the defensive read-only boundary. Everything is
# preserved (no existing check mutates state); the note records what each
# category needs and the constraint it carries.
DISPOSITION = {
    Category.PRIVILEGES: ("preserve", "Local /proc + security-module reads."),
    Category.FILESYSTEM: ("preserve", "Local mount/device/cgroup metadata reads."),
    Category.NAMESPACES: ("preserve", "Local namespace + uid_map reads."),
    Category.KUBERNETES: ("preserve (read-only active)",
                          "GET/LIST + non-persistent SelfSubject*Review under --active."),
    Category.CLOUD: ("preserve (read-only active)",
                     "Endpoint reachability under --active; never retrieves credentials."),
    Category.SOCKETS: ("preserve",
                       "Socket metadata only; never connects to issue control requests."),
    Category.SECRETS: ("preserve", "Redacted env/mount inspection."),
    Category.RUNTIME: ("preserve (potential-exposure only)",
                       "Version fingerprint; must stay potential-exposure (backports)."),
    Category.KERNEL: ("preserve (potential-exposure only)",
                      "Version/config advisory; must stay potential-exposure."),
    Category.CHAIN: ("preserve", "Composite of local observations; scored once."),
}

ID_RE = re.compile(r"EW-[A-Z0-9]+-[0-9]+[A-Z-]*")


def finding_ids_for(module: str, prefix: str) -> list[str]:
    path = CHECKS_DIR / f"{module}.py"
    text = path.read_text() if path.exists() else ""
    ids = {m for m in ID_RE.findall(text) if m.startswith(prefix + "-")}
    return sorted(ids)


def build() -> dict:
    by_cat: dict[str, dict] = {}
    for check in CheckRegistry.all_checks():
        cat = check.category
        bucket = by_cat.setdefault(cat.value, {
            "category": cat.value,
            "id_prefix": PREFIX[cat],
            "disposition": DISPOSITION[cat][0],
            "note": DISPOSITION[cat][1],
            "checks": [],
            "finding_ids": set(),
        })
        bucket["checks"].append({
            "name": check.name or check.__name__,
            "module": check.__module__.split(".")[-1],
            "description": (check.description or "").strip(),
        })
        bucket["finding_ids"].update(
            finding_ids_for(check.__module__.split(".")[-1], PREFIX[cat])
        )

    categories = []
    for cat in Category:
        if cat.value in by_cat:
            b = by_cat[cat.value]
            b["checks"].sort(key=lambda c: c["name"])
            b["finding_ids"] = sorted(b["finding_ids"])
            categories.append(b)

    return {
        "escapewatch_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "check_class_count": len(CheckRegistry.all_checks()),
        "finding_id_count": sum(len(c["finding_ids"]) for c in categories),
        "categories": categories,
    }


def write_json(catalog: dict) -> None:
    out = ROOT / "schemas" / "check-catalog.json"
    out.write_text(json.dumps(catalog, indent=2) + "\n")


def write_markdown(catalog: dict) -> None:
    lines: list[str] = []
    lines.append("# EscapeWatch baseline check inventory")
    lines.append("")
    lines.append(
        "Phase 0 / M1 deliverable: the catalog of checks in the current branch, "
        "classified against the defensive, read-only product boundary. "
        "**Generated** by `tools/build_inventory.py` — do not edit by hand."
    )
    lines.append("")
    lines.append(
        f"- EscapeWatch version: `{catalog['escapewatch_version']}`  ·  "
        f"schema `{catalog['schema_version']}`"
    )
    lines.append(
        f"- Registered check classes: **{catalog['check_class_count']}**  ·  "
        f"finding identifiers: **{catalog['finding_id_count']}**"
    )
    lines.append("")
    lines.append(
        "All existing checks are read-only and are preserved; none mutates host, "
        "runtime, or cluster state. The *disposition* column records each "
        "category's access needs and constraints under the "
        "[safety contract](safety-contract.md). Finding states follow the "
        "[evidence model](evidence-model.md). Per the roadmap, the Kubernetes "
        "gap list and any non-Kubernetes additions require a fresh baseline "
        "comparison before implementation.")
    lines.append("")
    for cat in catalog["categories"]:
        lines.append(f"## {cat['category']}  (`{cat['id_prefix']}-*`)")
        lines.append("")
        lines.append(f"- **Disposition:** {cat['disposition']} — {cat['note']}")
        lines.append(f"- **Finding IDs:** {', '.join(f'`{i}`' for i in cat['finding_ids'])}")
        lines.append("")
        lines.append("| Check | Module | Description |")
        lines.append("|---|---|---|")
        for c in cat["checks"]:
            lines.append(f"| `{c['name']}` | `{c['module']}` | {c['description']} |")
        lines.append("")
    (ROOT / "docs" / "check-inventory.md").write_text("\n".join(lines) + "\n")


def main() -> None:
    catalog = build()
    write_json(catalog)
    write_markdown(catalog)
    print(
        f"Wrote schemas/check-catalog.json and docs/check-inventory.md "
        f"({catalog['check_class_count']} checks, {catalog['finding_id_count']} finding IDs)."
    )


if __name__ == "__main__":
    main()
