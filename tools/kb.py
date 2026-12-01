#!/usr/bin/env python3
"""SMX knowledge lookup — query the bundled CWE / OWASP WSTG / MITRE ATT&CK data.

The datasets live in knowledge/data/*.json (CWE 956, WSTG 133, ATT&CK 706 entries),
each an object with an `entries` array of {id, name, category, description, url}.

Usage
-----
    python3 tools/kb.py cwe CWE-89            # exact id lookup
    python3 tools/kb.py attack T1190          # exact id lookup
    python3 tools/kb.py wstg "object level"   # keyword search within a dataset
    python3 tools/kb.py all sql injection     # keyword search across all three
    python3 tools/kb.py cwe sql --limit 5     # cap results

Stdlib only. Deterministic, offline.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

KB_DIR = pathlib.Path(__file__).resolve().parent.parent / "knowledge" / "data"
SETS = {"cwe": "cwe.json", "wstg": "wstg.json", "attack": "attack.json"}


def load(name: str) -> dict:
    p = KB_DIR / SETS[name]
    return json.loads(p.read_text(encoding="utf-8"))


def looks_like_id(q: str, name: str) -> bool:
    patterns = {
        "cwe": r"^cwe-\d+$",
        "attack": r"^t\d{4}(\.\d{3})?$",
        "wstg": r"^wstg-[a-z]+-\d+$",
    }
    return bool(re.match(patterns.get(name, r"$^"), q.strip().lower()))


def fmt(entry: dict, dataset: str) -> str:
    cat = entry.get("category")
    cat = ("/".join(cat) if isinstance(cat, list) else cat) or ""
    head = f"[{dataset.upper()}] {entry.get('id','')} — {entry.get('name','')}"
    if cat:
        head += f"  ({cat})"
    desc = (entry.get("description") or "").strip()
    url = entry.get("url", "")
    return f"{head}\n    {desc}\n    {url}".rstrip()


def search(dataset: str, query: str, limit: int) -> list[str]:
    data = load(dataset)
    entries = data.get("entries", [])
    q = query.strip().lower()
    results = []
    if looks_like_id(q, dataset):
        for e in entries:
            if str(e.get("id", "")).lower() == q:
                return [fmt(e, dataset)]
    terms = [t for t in re.split(r"\s+", q) if t]
    for e in entries:
        hay = f"{e.get('id','')} {e.get('name','')} {e.get('description','')}".lower()
        if all(t in hay for t in terms):
            results.append(fmt(e, dataset))
            if len(results) >= limit:
                break
    return results


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Query bundled CWE / WSTG / ATT&CK knowledge.")
    ap.add_argument("dataset", choices=list(SETS) + ["all"])
    ap.add_argument("query", nargs="+", help="an id (CWE-89, T1190, WSTG-ATHZ-01) or keywords")
    ap.add_argument("--limit", type=int, default=10)
    args = ap.parse_args(argv)

    query = " ".join(args.query)
    targets = list(SETS) if args.dataset == "all" else [args.dataset]
    found = 0
    for ds in targets:
        for line in search(ds, query, args.limit):
            print(line)
            print()
            found += 1
    if not found:
        print(f"No match for {query!r} in {', '.join(targets)}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
