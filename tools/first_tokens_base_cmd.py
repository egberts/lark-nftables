#!/usr/bin/env python3
"""Extract and check the nftables first-token dispatcher around `base_cmd`.

Bison's ``--graph`` output for ``doc/parser_bison.y`` contains the complete
LALR automaton.  State 1 (the state reached immediately after ``input``) is the
first-token dispatcher: every edge out of it is either a literal terminal, a
nonterminal that expands to one, or the default reduction of
``family_spec: /* empty */`` on the identifier lookaheads ``string`` and
``last``.

This tool generates a temporary graph with Bison, writes a human-readable
report, and checks the runtime constants in ``nftables_lark/first_tokens.py``
against the automaton.  It never reads or rewrites the reference PNG or the
hand-reviewed ``doc/nftables-tokens-first-level.dot`` diagram::

    python3 tools/first_tokens_base_cmd.py            # write first_tokens_base_cmd.{md,json}
    python3 tools/first_tokens_base_cmd.py --check    # check runtime sets
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GRAMMAR = REPO_ROOT / "doc" / "parser_bison.y"
DEFAULT_REPORTS = REPO_ROOT / "reports"
RUNTIME_MODULE = REPO_ROOT / "nftables_lark" / "first_tokens.py"

# Destination kernel productions identify the dispatch groups in the Bison DOT.
DISPATCH_GROUPS = {
    "$accept": (None, "End of input"),
    "stmt_separator": ("SEPARATOR_KEYWORDS", "Statement separators"),
    "common_block": ("COMMON_BLOCK_KEYWORDS", "Common blocks"),
    "base_cmd": ("EXPLICIT_COMMAND_KEYWORDS", "Explicit commands"),
    "add_cmd": ("IMPLICIT_COMMAND_KEYWORDS", "Implicit commands"),
    "family_spec_explicit": ("FAMILY_KEYWORDS", "Explicit families"),
}

STATE_RE = re.compile(r'^\s*(?:"(?P<redux>\d+R\d+)"|(?P<state>\d+))\s+\[label="(?P<label>.*)"\]')
EDGE_RE = re.compile(r'^\s*(?P<source>\d+)\s+->\s+(?P<target>"[^"]+"|\d+)\s+\[(?P<attrs>.*)\]')


def decode_dot_label(raw: str) -> str:
    """Unescape the small subset Bison uses inside DOT label strings."""
    return (
        raw.replace("\\\\", "\\")
        .replace('\\"', '"')
        .replace("\\l", "\n")
        .replace("\\n", "\n")
    )


def parse_dot(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    states: dict[int, str] = {}
    reductions: dict[str, str] = {}
    edges: list[dict] = []

    for line in text.splitlines():
        match = STATE_RE.match(line)
        if match:
            label = decode_dot_label(match.group("label"))
            if match.group("state") is not None:
                states[int(match.group("state"))] = label
            else:
                reductions[match.group("redux")] = label
            continue
        match = EDGE_RE.match(line)
        if not match:
            continue
        target = match.group("target")
        if target.startswith('"'):
            target = target.strip('"')
        else:
            target = int(target)
        attrs = match.group("attrs")
        label_match = re.search(r'label="((?:\\.|[^"\\])*)"', attrs)
        label = decode_dot_label(label_match.group(1)) if label_match else None
        style_match = re.search(r'style=(\w+)', attrs)
        edges.append(
            {
                "source": int(match.group("source")),
                "target": target,
                "label": label,
                "style": style_match.group(1) if style_match else "solid",
            }
        )

    return {"states": states, "reductions": reductions, "edges": edges}


def first_token_state(automaton: dict) -> int:
    """Return the state reached immediately after the start state."""
    for edge in automaton["edges"]:
        if edge["source"] == 0 and edge["label"] == "input":
            return int(edge["target"])
    raise SystemExit("could not find the 'input' edge from state 0")


def describe_state(automaton: dict, state: int) -> list[str]:
    label = automaton["states"].get(state, "")
    items = []
    for line in label.splitlines():
        line = line.strip()
        if not line or re.fullmatch(r"State \d+", line):
            continue
        items.append(line)
    return items[:4]


def analyse(automaton: dict, state: int) -> dict:
    terminals: list[dict] = []
    nonterminals: list[dict] = []
    reductions: list[dict] = []
    epsilon = False

    for edge in automaton["edges"]:
        if edge["source"] != state:
            continue
        target = edge["target"]
        label = edge["label"]
        entry = {
            "label": label,
            "target": target,
            "items": describe_state(automaton, target) if isinstance(target, int) else [],
        }
        if edge["style"] == "dashed":
            nonterminals.append(entry)
        elif edge["style"] == "dotted":
            epsilon = True
        elif isinstance(target, str) and target.endswith(tuple("R0123456789")):
            # Bison puts the lookahead set on the edge label and the rule name
            # on the reduction node itself.
            reduction_label = automaton["reductions"].get(target, "")
            lookaheads = re.findall(r'"([^"]+)"', label or "")
            reductions.append(
                {
                    "production": target,
                    "lookaheads": lookaheads,
                    "production_label": reduction_label,
                }
            )
        else:
            literal = label.strip('"') if label else ""
            terminals.append({**entry, "literal": literal})

    return {
        "state": state,
        "state_items": describe_state(automaton, state),
        "terminals": terminals,
        "nonterminals": nonterminals,
        "reductions": reductions,
        "epsilon": epsilon,
    }


def runtime_constants() -> dict:
    import importlib.util

    spec = importlib.util.spec_from_file_location("_nftables_first_tokens", RUNTIME_MODULE)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {RUNTIME_MODULE}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return {
        name: getattr(module, name)
        for name in (
            "SEPARATOR_KEYWORDS",
            "COMMON_BLOCK_KEYWORDS",
            "EXPLICIT_COMMAND_KEYWORDS",
            "IMPLICIT_COMMAND_KEYWORDS",
            "FAMILY_KEYWORDS",
            "FIRST_TOKEN_KEYWORDS",
            "IDENTIFIER_LOOKAHEADS",
            "EOF_TOKEN",
        )
    }


def dispatch_groups(analysis: dict) -> dict[str, list[str]]:
    groups = {production: [] for production in DISPATCH_GROUPS}
    for entry in analysis["terminals"]:
        if not entry["items"]:
            raise ValueError(f"no destination kernel item for {entry['literal']!r}")
        production = entry["items"][0].split(maxsplit=2)[1].removesuffix(":")
        if production not in groups:
            raise ValueError(f"unrecognized dispatch production {production!r}")
        groups[production].append(entry["literal"])
    return groups


def identifier_lookaheads(analysis: dict) -> set[str]:
    return {
        token
        for reduction in analysis["reductions"]
        for token in reduction["lookaheads"]
    }


def check_runtime(analysis: dict, groups: dict[str, list[str]]) -> list[str]:
    problems: list[str] = []
    runtime = runtime_constants()
    terminal_literals = {entry["literal"] for entry in analysis["terminals"]}
    # "end of file" is a dispatcher edge but not a word the detector can see.
    terminal_literals.discard("end of file")

    runtime_keywords = set(runtime.get("FIRST_TOKEN_KEYWORDS", set()))
    for missing in sorted(terminal_literals - runtime_keywords):
        problems.append(f"automaton first token {missing!r} missing from FIRST_TOKEN_KEYWORDS")
    for extra in sorted(runtime_keywords - terminal_literals):
        problems.append(f"FIRST_TOKEN_KEYWORDS contains {extra!r}, not in automaton state {analysis['state']}")

    for production, (constant, _) in DISPATCH_GROUPS.items():
        if constant is None:
            if groups[production] != [runtime["EOF_TOKEN"]]:
                problems.append("EOF_TOKEN differs from the Bison end-of-input edge")
        elif set(groups[production]) != runtime[constant]:
            problems.append(f"{constant} differs from Bison {production}: {', '.join(groups[production])}")

    lookaheads = identifier_lookaheads(analysis)
    runtime_lookaheads = set(runtime.get("IDENTIFIER_LOOKAHEADS", set()))
    for missing in sorted(lookaheads - runtime_lookaheads):
        problems.append(f"identifier lookahead {missing!r} missing from IDENTIFIER_LOOKAHEADS")
    for extra in sorted(runtime_lookaheads - lookaheads):
        problems.append(f"IDENTIFIER_LOOKAHEADS contains {extra!r}, not in automaton")
    return problems


def markdown_report(analysis: dict, automaton: dict, problems: list[str],
                    source: str = "doc/parser_bison.y") -> str:
    lines = ["# nftables base_cmd and top-level first tokens", ""]
    lines.append(
        f"Generated from `{source}` with Bison 3.8.2 "
        f"({len(automaton['states'])} states, {len(automaton['edges'])} edges)."
    )
    lines.append("")
    lines.append(f"Dispatcher state: **{analysis['state']}**")
    lines.append("")
    if analysis["state_items"]:
        lines.append("```text")
        lines.extend(analysis["state_items"])
        lines.append("```")
        lines.append("")

    lines.append("## Literal first tokens")
    lines.append("")
    lines.append("| Token | Destination state | First kernel item |")
    lines.append("| --- | ---: | --- |")
    for entry in analysis["terminals"]:
        first_item = entry["items"][0] if entry["items"] else ""
        first_item = first_item.replace("|", "\\|")
        lines.append(f"| `{entry['literal']}` | {entry['target']} | `{first_item}` |")
    lines.append("")

    lines.append("## Identifier lookaheads")
    lines.append("")
    lines.append(
        "The empty `family_spec` production is reduced on these lookaheads, "
        "which is what makes an arbitrary identifier a legal line start:"
    )
    lines.append("")
    for reduction in analysis["reductions"]:
        lookaheads = ", ".join(f"`{name}`" for name in reduction["lookaheads"])
        lines.append(f"- `{reduction['production']}`: {lookaheads}")
    lines.append("")

    lines.append("## Nonterminal edges")
    lines.append("")
    for entry in analysis["nonterminals"]:
        first_item = entry["items"][0] if entry["items"] else ""
        lines.append(f"- `{entry['label']}` -> state {entry['target']} (`{first_item}`)")
    lines.append("")

    lines.append("## Runtime check")
    lines.append("")
    if problems:
        lines.append("**Mismatch with `nftables_lark/first_tokens.py`:**")
        lines.append("")
        for problem in problems:
            lines.append(f"- {problem}")
    else:
        lines.append("`nftables_lark/first_tokens.py` matches this state.")
    lines.append("")
    return "\n".join(lines)


def generate_automaton(grammar: Path, directory: Path) -> Path:
    dot = directory / "parser_bison.dot"
    result = subprocess.run(
        ["bison", f"--graph={dot}", "-o", str(directory / "parser.c"), str(grammar)],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        raise SystemExit(f"Bison could not read {grammar}:\n{result.stderr.strip()}")
    return dot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--grammar", type=Path, default=DEFAULT_GRAMMAR, help="Bison grammar source")
    parser.add_argument("--dot", type=Path, help="optional pre-generated Bison --graph DOT")
    parser.add_argument("--reports", type=Path, default=DEFAULT_REPORTS, help="report directory")
    parser.add_argument("--check", action="store_true", help="check runtime constants against Bison")
    parser.add_argument("--quiet", action="store_true", help="do not print the report summary")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="nft-first-tokens-") as tempdir:
        dot = args.dot or generate_automaton(args.grammar, Path(tempdir))
        automaton = parse_dot(dot)
    state = first_token_state(automaton)
    analysis = analyse(automaton, state)
    groups = dispatch_groups(analysis)
    problems = check_runtime(analysis, groups)
    source = str(args.dot) if args.dot else str(args.grammar.relative_to(REPO_ROOT))

    if not args.check:
        args.reports.mkdir(parents=True, exist_ok=True)
        markdown_path = args.reports / "first_tokens_base_cmd.md"
        json_path = args.reports / "first_tokens_base_cmd.json"
        markdown_path.write_text(
            markdown_report(analysis, automaton, problems, source), encoding="utf-8"
        )
        payload = {
            "source": source,
            "states": len(automaton["states"]),
            "edges": len(automaton["edges"]),
            "dispatcher_state": state,
            "analysis": analysis,
            "problems": problems,
        }
        json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if not args.quiet:
            print(f"wrote {markdown_path.relative_to(REPO_ROOT)}")
            print(f"wrote {json_path.relative_to(REPO_ROOT)}")
            print(
                f"state {state}: {len(analysis['terminals'])} literal tokens, "
                f"{len(analysis['nonterminals'])} nonterminal edges, "
                f"{len(analysis['reductions'])} lookahead reductions"
            )

    if problems:
        print("first-token mismatch:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    if args.check and not args.quiet:
        print("first-token checks passed against the Bison parser")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
