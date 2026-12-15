#!/usr/bin/env python3
"""Generate FIRST-token data for the named productions in the nftables grammar.

Run with Bison installed. Reports include one JSON file for each named
nonterminal with children and a combined JSON catalog. Use `--check` to
compare the checked-in reports with freshly computed data.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

from first_tokens_base_cmd import REPO_ROOT


DEFAULT_GRAMMAR = REPO_ROOT / "doc" / "parser_bison.y"
DEFAULT_SCANNER = REPO_ROOT / "doc" / "scanner.l"
DEFAULT_REPORTS = REPO_ROOT / "reports" / "first-tokens"
COMBINED_NAME = "first_tokens_all.json"
NAMED_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z_0-9.-]*")
TOKEN_ENUM = re.compile(r"\benum \w*tokentype\s*\{(.*?)^\s*\};", re.M | re.S)
SCANNER_LITERAL = re.compile(
    r'^[ \t]*(?:<[^>\n]+>)?[ \t]*("(?:\\.|[^"\\\n])*")[ \t]+'
    r'\{([^\n]*)\}[ \t]*(?:/\*.*\*/[ \t]*)?$',
    re.M,
)
RETURN_TOKEN = re.compile(r"\breturn[ \t]+([A-Za-z_]\w*|'(?:\\.|[^'\\\n])');")


def path_label(path):
    path = path.resolve()
    return str(path.relative_to(REPO_ROOT)) if path.is_relative_to(REPO_ROOT) else str(path)


def bison_grammar(path, bison):
    with tempfile.TemporaryDirectory(prefix="nft-first-tokens-") as directory:
        temp = Path(directory)
        xml = temp / "grammar.xml"
        header = temp / "grammar.h"
        result = subprocess.run(
            [bison, f"--xml={xml}", f"--defines={header}", "-o", str(temp / "grammar.c"), str(path)],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode != 0:
            raise ValueError(f"Bison could not read {path}:\n{result.stderr.strip()}")
        root = ET.parse(xml).getroot()
        enum = TOKEN_ENUM.search(header.read_text(encoding="utf-8"))
        if enum is None:
            raise ValueError("Bison's generated header contains no token enumeration")
        names = {int(number): name for name, number in
                 re.findall(r"^\s*(\w+)\s*=\s*(-?\d+)", enum[1], re.M)}
        return root.find("grammar"), names, root.get("version")


def grammar_body(path):
    sections = re.split(r"^%%[ \t]*$", path.read_text(encoding="utf-8"), maxsplit=2, flags=re.M)
    if len(sections) < 2:
        raise ValueError(f"{path}: no grammar section")
    return sections[1], sections[0].count("\n") + 1


def scanner_spellings(path):
    body, _ = grammar_body(path)
    spellings = defaultdict(list)
    for match in SCANNER_LITERAL.finditer(body):
        token = RETURN_TOKEN.search(match[2])
        if token is not None:
            spelling = ast.literal_eval(match[1])
            if spelling not in spellings[token[1]]:
                spellings[token[1]].append(spelling)
    return spellings


def terminal_catalog(grammar, names, spellings):
    terminals = {}
    mapping = {}
    for terminal in grammar.findall("terminals/terminal"):
        symbol = terminal.attrib["name"]
        number = int(terminal.attrib["token-number"])
        name = names.get(number, symbol)
        label = ast.literal_eval(symbol) if symbol.startswith(('"', "'")) else symbol
        literals = spellings.get(name, [])
        if symbol == "error" or name == "JUNK":
            kind = "recovery"
        elif number == 0:
            kind = "end-of-input"
        elif name in {"NEWLINE", "CRLF"}:
            kind = "layout"
        elif terminal.get("type") or not literals:
            kind = "value"
        else:
            kind = "literal"
        terminals[name] = {
            "bison_symbol": symbol, "label": label, "token_number": number, "kind": kind,
            "spellings": literals,
        }
        mapping[symbol] = name
    return terminals, mapping


def prefix_first(children, first, nullable):
    tokens = set()
    for child in children:
        tokens.update(first[child])
        if child not in nullable:
            return tokens, False
    return tokens, True


def first_sets(productions, terminals):
    first = {symbol: {symbol} for symbol in terminals}
    first.update({name: set() for name in productions})
    nullable = set()
    changed = True
    while changed:
        changed = False
        for name, alternatives in productions.items():
            for _, children in alternatives:
                tokens, empty = prefix_first(children, first, nullable)
                if not tokens <= first[name]:
                    first[name].update(tokens)
                    changed = True
                if empty and name not in nullable:
                    nullable.add(name)
                    changed = True
    return first, nullable


def build_catalog(grammar_path, scanner_path, bison):
    grammar, names, version = bison_grammar(grammar_path, bison)
    terminals, mapping = terminal_catalog(grammar, names, scanner_spellings(scanner_path))
    body, offset = grammar_body(grammar_path)
    source_lines = {
        match[1]: offset + body.count("\n", 0, match.start())
        for match in re.finditer(r"^([A-Za-z_][A-Za-z_0-9.-]*)[ \t]*:", body, re.M)
    }
    productions = {item.attrib["name"]: [] for item in grammar.findall("nonterminals/nonterminal")}
    for rule in grammar.findall("rules/rule"):
        children = tuple(symbol.text for symbol in rule.findall("rhs/symbol"))
        productions[rule.findtext("lhs")].append((int(rule.attrib["number"]), children))
    first, nullable = first_sets(productions, mapping)

    symbols = {}
    for name in sorted(productions):
        if not NAMED_SYMBOL.fullmatch(name):
            continue
        alternatives = []
        for number, children in productions[name]:
            tokens, empty = prefix_first(children, first, nullable)
            alternatives.append({
                "bison_rule": number,
                "children": [mapping.get(child, child) for child in children
                             if not (child in nullable and not NAMED_SYMBOL.fullmatch(child))],
                "nullable": empty,
                "first_tokens": sorted(mapping[token] for token in tokens),
            })
        symbols[name] = {
            "source_line": source_lines.get(name), "nullable": name in nullable,
            "first_tokens": sorted(mapping[token] for token in first[name]),
            "alternatives": alternatives,
        }
    return {
        "schema_version": 1, "grammar": path_label(grammar_path), "scanner": path_label(scanner_path),
        "bison_version": version, "terminals": dict(sorted(terminals.items())), "nonterminals": symbols,
    }


def render_reports(catalog):
    def render(data):
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"

    yield COMBINED_NAME, render(catalog)
    metadata = {key: value for key, value in catalog.items() if key not in {"terminals", "nonterminals"}}
    for name, production in catalog["nonterminals"].items():
        if not any(item["children"] for item in production["alternatives"]):
            continue
        filename = f"first_tokens_{name}.json"
        if filename == COMBINED_NAME:
            raise ValueError(f"Production {name!r} collides with the combined report name")
        yield filename, render({
            **metadata, "nonterminal": name, **production,
            "terminals": {token: catalog["terminals"][token] for token in production["first_tokens"]},
        })


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--grammar", type=Path, default=DEFAULT_GRAMMAR, help="Bison grammar source")
    parser.add_argument("--scanner", type=Path, default=DEFAULT_SCANNER, help="Flex scanner source")
    parser.add_argument("--reports", type=Path, default=DEFAULT_REPORTS, help="output directory")
    parser.add_argument("--bison", default="bison", help="Bison executable")
    parser.add_argument("--check", action="store_true", help="verify the generated reports")
    args = parser.parse_args(argv)
    try:
        catalog = build_catalog(args.grammar, args.scanner, args.bison)
        if not args.check:
            args.reports.mkdir(parents=True, exist_ok=True)
        count = 0
        for filename, rendered in render_reports(catalog):
            path = args.reports / filename
            if args.check:
                if path.read_text(encoding="utf-8") != rendered:
                    raise ValueError(f"{path}: report is stale")
            else:
                path.write_text(rendered, encoding="utf-8")
            count += 1
    except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"{exc}\n")
    verb = "Verified" if args.check else "Wrote"
    print(f"{verb} {count - 1} per-production reports and one combined report in {args.reports}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
