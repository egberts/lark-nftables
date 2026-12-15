#!/usr/bin/env python3
"""Report the first tokens of Bison's `rule` production.

Run `python3 tools/first_token_rules.py` to generate the Markdown and JSON
reports, or add `--check` to verify that both reports are up to date.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from first_tokens_base_cmd import DEFAULT_DOT, DEFAULT_REPORTS, REPO_ROOT, analyse, parse_dot


DEFAULT_GRAMMAR = REPO_ROOT / "doc" / "parser_bison.y"
PRODUCTIONS = ("rule", "rule_alloc", "stmt_list", "stmt")
RULE_ENTRY = re.compile(r"• rule(?=\s|$)")


def path_label(path: Path) -> str:
    path = path.resolve()
    return str(path.relative_to(REPO_ROOT)) if path.is_relative_to(REPO_ROOT) else str(path)


def production_lines(path: Path) -> dict[str, int]:
    lines = {}
    pattern = re.compile(r"^(" + "|".join(PRODUCTIONS) + r")\s*:")
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if match := pattern.match(line):
            lines[match[1]] = number
    missing = set(PRODUCTIONS) - lines.keys()
    if missing:
        raise ValueError(f"{path}: missing productions {', '.join(sorted(missing))}")
    return {name: lines[name] for name in PRODUCTIONS}


def rule_dispatch(grammar: Path, dot: Path) -> dict:
    productions = production_lines(grammar)
    automaton = parse_dot(dot)
    entries = []
    for edge in automaton["edges"]:
        if edge["label"] != "rule" or edge["style"] != "dashed":
            continue
        state = edge["source"]
        items = [line.strip() for line in automaton["states"][state].splitlines()
                 if line.strip() and not line.startswith("State ")]
        if not any(RULE_ENTRY.search(item) for item in items):
            continue
        entries.append((state, edge["target"], items, analyse(automaton, state)))
    direct = [entry for entry in entries if len(entry[2]) == 1]
    if not direct:
        raise ValueError(f"{dot}: no states entering rule directly")

    terminals = direct[0][3]["terminals"]
    first = {item["literal"] for item in terminals}
    contexts = []
    for state, destination, items, dispatch in entries:
        shifts = {item["literal"] for item in dispatch["terminals"]}
        if not first <= shifts or (len(items) == 1 and shifts != first):
            raise ValueError(f"{dot}: state {state} disagrees with the rule first-token set")
        contexts.append({
            "state": state, "rule_destination": destination, "items": items,
            "direct": len(items) == 1, "context_only_tokens": sorted(shifts - first),
        })
    return {
        "grammar": path_label(grammar), "source": path_label(dot), "production": "rule",
        "production_lines": productions, "reference_state": direct[0][0],
        "terminals": terminals, "contexts": contexts,
    }


def md_code(value: str) -> str:
    return "`" + value.replace("|", r"\|") + "`"


def markdown_report(report: dict) -> str:
    grammar, dot = report["grammar"], report["source"]
    count = len(report["terminals"])
    lines = [
        "# nftables rule first tokens",
        "",
        f"Bison's `rule` nonterminal has **{count} first tokens** in `{dot}`.",
        f"The grammar path in `{grammar}` is `rule → rule_alloc → stmt_list → stmt`.",
        "The plural `rules` is a command keyword in this grammar.",
        "",
        "## Bison entry states",
        "",
        "The direct states agree on the rule first-token set. Block states also",
        "shift tokens for their enclosing syntax, which are listed separately.",
        "",
        "| State | Rule destination | Entry item | Context-only tokens |",
        "| ---: | ---: | --- | --- |",
    ]
    for context in report["contexts"]:
        item = next(item for item in context["items"] if RULE_ENTRY.search(item))
        extra = ", ".join(map(md_code, context["context_only_tokens"])) or "—"
        lines.append(f"| {context['state']} | {context['rule_destination']} | {md_code(item)} | {extra} |")
    lines.extend([
        "", "## Rule first tokens", "",
        f"Shift destinations in direct entry state {report['reference_state']}.", "",
        "| Token | Destination state | First kernel item |", "| --- | ---: | --- |",
    ])
    for item in report["terminals"]:
        kernel = md_code(item["items"][0]) if item["items"] else "—"
        lines.append(f"| {md_code(item['literal'])} | {item['target']} | {kernel} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--grammar", type=Path, default=DEFAULT_GRAMMAR, help="Bison grammar source")
    parser.add_argument("--dot", type=Path, default=DEFAULT_DOT, help="Bison DOT automaton")
    parser.add_argument("--reports", type=Path, default=DEFAULT_REPORTS, help="report directory")
    parser.add_argument("--check", action="store_true", help="check that both reports are up to date")
    args = parser.parse_args(argv)

    try:
        report = rule_dispatch(args.grammar, args.dot)
        outputs = {
            "first_tokens_rules.md": markdown_report(report),
            "first_tokens_rules.json": json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        }
        if not args.check:
            args.reports.mkdir(parents=True, exist_ok=True)
        for name, rendered in outputs.items():
            path = args.reports / name
            if args.check:
                if path.read_text(encoding="utf-8") != rendered:
                    raise ValueError(f"{path}: report is stale")
            else:
                path.write_text(rendered, encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"{len(report['terminals'])} rule first tokens across {len(report['contexts'])} Bison entry states")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
