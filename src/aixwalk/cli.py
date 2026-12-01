"""Command-line interface for aixwalk."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from . import __version__
from .data import FRAMEWORK_LABELS, MAPPING_KEYS, categories, framework, get, lookup, title_for
from .export import render


def _cmd_list(args: argparse.Namespace) -> int:
    cats = categories()
    if args.json:
        print(json.dumps([{"id": c.id, "name": c.name} for c in cats], indent=2))
        return 0
    width = max(len(c.id) for c in cats)
    for cat in cats:
        print(f"{cat.id.ljust(width)}  {cat.name}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    try:
        cat = get(args.category)
    except KeyError as exc:
        print(f"aixwalk: {exc.args[0]}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(cat.to_dict(), indent=2))
        return 0
    print(f"{cat.id}  {cat.name}")
    print(f"  {cat.summary}")
    print(f"  lifecycle: {', '.join(cat.lifecycle)}   layers: {', '.join(cat.layers)}")
    if cat.adversarial_category:
        print(f"  adversarial category: {cat.adversarial_category}")
    for key in MAPPING_KEYS:
        ids = cat.mappings[key]
        if not ids:
            continue
        print(f"  {FRAMEWORK_LABELS[key]}:")
        for identifier in ids:
            title = title_for(key, identifier)
            print(f"    {identifier}  {title}".rstrip())
    if cat.cwe:
        print(f"  CWE: {', '.join(cat.cwe)}")
    return 0


def _cmd_lookup(args: argparse.Namespace) -> int:
    hits = lookup(args.identifier)
    if args.json:
        print(json.dumps([{"id": c.id, "name": c.name, "via": k} for c, k in hits], indent=2))
        return 0 if hits else 1
    if not hits:
        print(f"no categories map to {args.identifier!r}", file=sys.stderr)
        return 1
    for cat, key in hits:
        print(f"{cat.id}  {cat.name}  (via {FRAMEWORK_LABELS[key]})")
    return 0


def _cmd_frameworks(args: argparse.Namespace) -> int:
    rows = []
    for key in MAPPING_KEYS:
        fw = framework(key)
        rows.append(
            {
                "key": key,
                "title": fw["title"],
                "version": fw["version"],
                "items": len(fw["items"]),
                "source": fw["source"],
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        print(f"{row['key']:<14} {row['title']} (v{row['version']}, {row['items']} ids)")
        print(f"{'':<14} {row['source']}")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    text = render(args.format, expand_titles=args.expand_titles)
    if args.output and args.output != "-":
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aixwalk",
        description="Crosswalk between AI security frameworks: OWASP LLM Top 10, "
        "OWASP Agentic Top 10, MITRE ATLAS, NIST AI RMF and ISO/IEC 42001.",
    )
    parser.add_argument("--version", action="version", version=f"aixwalk {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="list all categories")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_list)

    p = sub.add_parser("show", help="show one category and its mappings")
    p.add_argument("category", help="category id, e.g. AIX-02")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_show)

    p = sub.add_parser("lookup", help="find categories that map to a framework id")
    p.add_argument("identifier", help="e.g. LLM01:2025, ASI02:2026, AML.T0051, 'MEASURE 2.7', A.7")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_lookup)

    p = sub.add_parser("frameworks", help="list the bundled framework reference data")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_frameworks)

    p = sub.add_parser("export", help="export the crosswalk as md, csv or json")
    p.add_argument("--format", choices=("md", "csv", "json"), default="md")
    p.add_argument("--expand-titles", action="store_true", help="json only: include titles")
    p.add_argument("-o", "--output", help="write to file instead of stdout")
    p.set_defaults(func=_cmd_export)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
