#!/usr/bin/env python3
"""Generate a coverage matrix for the nftables Lark grammar.

The matrix compares the implemented grammar with the four reference sources in
the prototype tree:

* ``doc/nftables.ebnf``                 (W3C-style EBNF)
* ``doc/parser_bison.y``                (authoritative Bison grammar)
* ``doc/scanner.l``                     (authoritative flex scanner)
* ``doc/nftables-tokens-first-level.dot`` (Bison LALR automaton; first-token oracle)
* the egberts ``vim-syntax-nftables``   (supplementary lexical reference;
  see ``doc/Vimscript.url``)

It writes ``reports/coverage_matrix.md``, ``reports/coverage_matrix.csv`` and
``reports/coverage_matrix.json``.  Matching is name-based after lowercasing and
normalising punctuation, which is deliberately approximate: a name match means
"this spelling exists in both sources", not that the productions are identical.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROTOTYPE = REPO_ROOT
DEFAULT_DOC = REPO_ROOT / "doc"
DEFAULT_VIM_CANDIDATES = (
    REPO_ROOT / "doc" / "developer-notes" / "vim-syntax-nftables" / "syntax" / "nftables",
    REPO_ROOT / "vim-syntax-nftables" / "syntax" / "nftables",
    REPO_ROOT / "vim-syntax-nftables" / "syntax",
    Path("/home/wolfe/work/github/vim-syntax-nftables/syntax"),
    Path("../vim-syntax-nftables/syntax"),
    Path("vim-syntax-nftables/syntax"),
)


def reference_path(prototype: Path, name: str) -> Path:
    """Find a reference file in the consolidated ``doc/`` directory.

    Newer checkouts keep every reference under the repository-root ``doc/``.
    The older prototype-local ``doc/`` and prototype-root layouts remain as
    fallbacks so the tool keeps working with an older tree.
    """
    for candidate in (
        DEFAULT_DOC / name,
        prototype / "doc" / name,
        prototype / name,
    ):
        if candidate.is_file():
            return candidate
    return DEFAULT_DOC / name


def normalise(name: str) -> str:
    name = name.lower()
    name = re.sub(r"[^a-z0-9]+", "_", name)
    return name.strip("_")


def parse_ebnf(path: Path) -> tuple[set[str], set[str]]:
    rules: set[str] = set()
    terminals: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if not match:
            continue
        name = match.group(1)
        if name.isupper():
            terminals.add(normalise(name))
        else:
            rules.add(normalise(name))
    return rules, terminals


def parse_bison(path: Path) -> tuple[set[str], set[str]]:
    rules: set[str] = set()
    tokens: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([a-z_][a-zA-Z0-9_]*)\s*:", line)
        if match:
            rules.add(normalise(match.group(1)))
        if line.lstrip().startswith("%token"):
            rest = line.split("%token", 1)[1]
            rest = re.sub(r'"[^"]*"', "", rest)
            rest = rest.split("//")[0]
            for token in re.findall(r"\b[A-Z][A-Z0-9_]*\b", rest):
                tokens.add(normalise(token))
    return rules, tokens


def parse_scanner(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    return {normalise(name) for name in re.findall(r"\breturn\s+([A-Z][A-Z0-9_]*)\s*;", text)}


def parse_lark(path: Path) -> tuple[set[str], set[str]]:
    rules: set[str] = set()
    terminals: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        rule = re.match(r"^[?!]?([a-z_][a-zA-Z0-9_]*)\s*:", line)
        if rule:
            rules.add(normalise(rule.group(1)))
            continue
        terminal = re.match(r"^([A-Z][A-Z0-9_]*)(?:\.\d+)?\s*:", line)
        if terminal:
            terminals.add(normalise(terminal.group(1)))
    return rules, terminals


def parse_vim(directory: Path | None) -> set[str]:
    if directory is None or not directory.is_dir():
        return set()
    groups: set[str] = set()
    pattern = re.compile(r"^\s*(?:syn|syntax)\s+(?:match|region|keyword)\s+([A-Za-z0-9_]+)")
    for path in directory.rglob("*.vim"):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = pattern.match(line)
            if not match:
                continue
            name = match.group(1)
            if name.startswith("nft_"):
                name = name[4:]
            groups.add(normalise(name))
    return groups


def find_vim(explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit)
        return path if path.is_dir() else None
    for candidate in DEFAULT_VIM_CANDIDATES:
        if candidate.is_dir():
            return candidate.resolve()
    return None


def read_vim_url(prototype: Path) -> str | None:
    url_file = reference_path(prototype, "Vimscript.url")
    if not url_file.is_file():
        return None
    url = url_file.read_text(encoding="utf-8").strip()
    return url or None


def build_matrix(ebnf_rules, ebnf_terms, bison_rules, bison_tokens, scanner_tokens, lark_rules, lark_terms, vim_groups):
    rows: dict[tuple[str, str], dict[str, bool]] = {}

    def add(kind: str, names, column: str):
        for name in names:
            row = rows.setdefault((kind, name), {})
            row[column] = True

    add("production", ebnf_rules, "ebnf")
    add("production", bison_rules, "bison")
    add("production", lark_rules, "lark")
    add("terminal", ebnf_terms, "ebnf")
    add("terminal", bison_tokens, "bison")
    add("terminal", scanner_tokens, "scanner")
    add("terminal", lark_terms, "lark")

    # The Vim syntax file is a supplementary keyword/lexical reference.  Attach
    # its group names to existing rows and keep unmatched names separate.
    lark_names = lark_rules | lark_terms
    unmatched_vim = set()
    for name in vim_groups:
        matched = False
        for kind in ("production", "terminal"):
            key = (kind, name)
            if key in rows:
                rows[key]["vim"] = True
                matched = True
        if not matched and name in lark_names:
            unmatched_vim.add(name)
        elif not matched:
            unmatched_vim.add(name)
    return rows, unmatched_vim


def coverage(source: set[str], target: set[str]) -> tuple[int, int]:
    return len(source & target), len(source)


def markdown_report(context: dict, rows, unmatched_vim) -> str:
    lines = ["# nftables grammar coverage matrix", ""]
    lines.append(
        "Name-based comparison between the implemented Lark grammar and the "
        "reference grammar/scanner/Vim sources.  A match means the normalized "
        "spelling occurs in both sources; it does not prove production-level "
        "equivalence."
    )
    lines += ["", "## Sources", "", "| Source | Productions/rules | Terminals/tokens |", "| --- | ---: | ---: |"]
    for label, key in (
        ("EBNF (`doc/nftables.ebnf`)", "ebnf"),
        ("Bison (`doc/parser_bison.y`)", "bison"),
        ("flex scanner (`doc/scanner.l`)", "scanner"),
        ("Lark (`nftables.lark`)", "lark"),
    ):
        src = context[key]
        rules = len(src["rules"]) if "rules" in src else "—"
        terminals = len(src["terminals"]) if "terminals" in src else len(src["tokens"])
        lines.append(f"| {label} | {rules} | {terminals} |")
    lines.append(f"| Vim syntax groups | — | {len(context['vim']['groups'])} |")
    if context["vim"].get("url"):
        lines.append(f"| Vim upstream | — | {context['vim']['url']} |")
    lines.append("")

    lines += ["## Coverage", "", "| Reference | Kind | Matched by Lark | Reference total | Coverage |", "| --- | --- | ---: | ---: | ---: |"]
    for label, key, kind in (
        ("EBNF", "ebnf_rules", "production"),
        ("Bison", "bison_rules", "production"),
        ("EBNF", "ebnf_terms", "terminal"),
        ("Bison", "bison_tokens", "terminal"),
        ("scanner", "scanner_tokens", "terminal"),
    ):
        matched, total = context["coverage"][key]
        pct = (100.0 * matched / total) if total else 0.0
        lines.append(f"| {label} | {kind} | {matched} | {total} | {pct:.1f}% |")
    lines.append("")

    lines += ["## Implemented grammar size", ""]
    lines.append(f"- Lark rules: {len(context['lark']['rules'])}")
    lines.append(f"- Lark terminals: {len(context['lark']['terminals'])}")
    lines.append(f"- Lark rules with an upstream name: {context['matched_lark_rules']}")
    lines.append(f"- Lark terminals with an upstream name: {context['matched_lark_terminals']}")
    lines.append("")

    lines += ["## Largest upstream gaps", ""]
    for label, key in (
        ("EBNF productions missing from Lark", "missing_ebnf_rules"),
        ("Bison rules missing from Lark", "missing_bison_rules"),
        ("EBNF terminals missing from Lark", "missing_ebnf_terms"),
        ("Bison tokens missing from Lark", "missing_bison_tokens"),
        ("scanner tokens missing from Lark", "missing_scanner_tokens"),
    ):
        missing = context["missing"][key]
        lines.append(f"### {label} ({len(missing)})")
        lines.append("")
        if missing:
            shown = missing[:80]
            lines.append(", ".join(f"`{name}`" for name in shown))
            if len(missing) > len(shown):
                lines.append("")
                lines.append(f"… {len(missing) - len(shown)} more (see JSON/CSV).")
        else:
            lines.append("_None._")
        lines.append("")

    lines += ["## Vim reference", ""]
    if context["vim"].get("url"):
        lines.append(f"- Upstream: {context['vim']['url']}")
    lines.append(f"- Local clone: {context['vim']['path'] or 'not found'}")
    lines.append(f"- Syntax groups discovered: {len(context['vim']['groups'])}")
    lines.append(f"- Group names with a matching Lark rule/terminal: {context['vim']['matched']}")
    lines.append(f"- Group names without a direct name match: {len(unmatched_vim)}")
    lines.append("")
    lines.append(
        "The Vim syntax file is a hand-written LL(1)-style state machine with "
        "distinct groups for the same production in different contexts.  Name "
        "matches are therefore a lower bound and are reported as a supplementary "
        "reference, not a target metric."
    )
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--prototype", type=Path, default=DEFAULT_PROTOTYPE)
    parser.add_argument("--vim", help="path to vim-syntax-nftables/syntax")
    parser.add_argument("--outdir", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)

    proto = args.prototype
    ebnf_rules, ebnf_terms = parse_ebnf(reference_path(proto, "nftables.ebnf"))
    bison_rules, bison_tokens = parse_bison(reference_path(proto, "parser_bison.y"))
    scanner_tokens = parse_scanner(reference_path(proto, "scanner.l"))
    lark_rules, lark_terms = parse_lark(proto / "nftables_lark" / "grammar" / "nftables.lark")
    vim_path = find_vim(args.vim)
    vim_groups = parse_vim(vim_path)

    rows, unmatched_vim = build_matrix(
        ebnf_rules, ebnf_terms, bison_rules, bison_tokens, scanner_tokens,
        lark_rules, lark_terms, vim_groups,
    )

    context = {
        "prototype": str(proto.resolve()),
        "vim": {
            "path": str(vim_path) if vim_path else None,
            "groups": vim_groups,
            "url": read_vim_url(proto),
        },
        "ebnf": {"rules": ebnf_rules, "terminals": ebnf_terms},
        "bison": {"rules": bison_rules, "terminals": bison_tokens},
        "scanner": {"tokens": scanner_tokens},
        "lark": {"rules": lark_rules, "terminals": lark_terms},
        "coverage": {
            "ebnf_rules": coverage(ebnf_rules, lark_rules),
            "bison_rules": coverage(bison_rules, lark_rules),
            "ebnf_terms": coverage(ebnf_terms, lark_terms),
            "bison_tokens": coverage(bison_tokens, lark_terms),
            "scanner_tokens": coverage(scanner_tokens, lark_terms),
        },
        "missing": {
            "missing_ebnf_rules": sorted(ebnf_rules - lark_rules),
            "missing_bison_rules": sorted(bison_rules - lark_rules),
            "missing_ebnf_terms": sorted(ebnf_terms - lark_terms),
            "missing_bison_tokens": sorted(bison_tokens - lark_terms),
            "missing_scanner_tokens": sorted(scanner_tokens - lark_terms),
        },
        "matched_lark_rules": len(lark_rules & (ebnf_rules | bison_rules)),
        "matched_lark_terminals": len(lark_terms & (ebnf_terms | bison_tokens | scanner_tokens)),
        "vim_matched": len(vim_groups & (lark_rules | lark_terms)),
        "vim_unmatched": sorted(unmatched_vim),
    }
    context["vim"]["matched"] = context["vim_matched"]

    outdir = args.outdir
    outdir.mkdir(parents=True, exist_ok=True)

    (outdir / "coverage_matrix.md").write_text(markdown_report(context, rows, unmatched_vim), encoding="utf-8")

    with (outdir / "coverage_matrix.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["kind", "name", "ebnf", "bison", "scanner", "vim", "lark"])
        for (kind, name), flags in sorted(rows.items()):
            writer.writerow([
                kind, name,
                int(bool(flags.get("ebnf"))),
                int(bool(flags.get("bison"))),
                int(bool(flags.get("scanner"))),
                int(bool(flags.get("vim"))),
                int(bool(flags.get("lark"))),
            ])

    def serialisable(value):
        if isinstance(value, set):
            return sorted(value)
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, dict):
            return {k: serialisable(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [serialisable(v) for v in value]
        return value

    payload = dict(context)
    payload["matrix"] = [
        {"kind": kind, "name": name, **{k: bool(v) for k, v in flags.items()}}
        for (kind, name), flags in sorted(rows.items())
    ]
    (outdir / "coverage_matrix.json").write_text(
        json.dumps(serialisable(payload), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"wrote {outdir / 'coverage_matrix.md'}")
    print(f"wrote {outdir / 'coverage_matrix.csv'} ({len(rows)} rows)")
    print(f"wrote {outdir / 'coverage_matrix.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
