"""Tests for the Bison state-1 top-level first-token detector."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from helpers import assert_round_trip
from nftables_lark import parse_tree
from nftables_lark.first_tokens import (
    COMMON_BLOCK_KEYWORDS,
    EXPLICIT_COMMAND_KEYWORDS,
    FAMILY_KEYWORDS,
    FIRST_TOKEN_KEYWORDS,
    IDENTIFIER_LOOKAHEADS,
    IMPLICIT_COMMAND_KEYWORDS,
    KIND_COMMON_BLOCK,
    KIND_EXPLICIT_COMMAND,
    KIND_FAMILY,
    KIND_IDENTIFIER,
    KIND_IMPLICIT_COMMAND,
    KIND_SEPARATOR,
    SEPARATOR_KEYWORDS,
    classify_first_token,
    first_statement_tokens,
    first_token,
    iter_first_tokens,
)

from nftables_lark.parser import build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
MAIN = REPO_ROOT / "main.py"
FIRST_TOKENS_TOOL = REPO_ROOT / "tools" / "first_tokens_base_cmd.py"
FIRST_LEVEL_PNG = REPO_ROOT / "doc" / "nftables-tokens-first-level.png"

# Every literal token leaving Bison state 1, with one minimal line that is
# accepted by the Lark grammar.  ``newline`` and ``semicolon`` are separators
# and are covered by the scanner tests.
FIRST_TOKEN_LINES = {
    "include": 'include "x.nft"',
    "define": "define x = 1",
    "redefine": "redefine x = 2",
    "undefine": "undefine x",
    "synproxy": "synproxy inet t s mss 1460",
    "table": "table inet t",
    "chain": "chain inet t c",
    "rule": "rule inet t c accept",
    "set": "set inet t s { type ipv4_addr; }",
    "element": "element inet t s { 1.2.3.4 }",
    "map": "map inet t m { type ipv4_addr : verdict; }",
    "flowtable": (
        "flowtable inet t f { hook ingress priority 0; devices = { eth0 }; }"
    ),
    "inet": "inet t c accept",
    "netdev": "netdev t c accept",
    "add": "add table inet t",
    "replace": "replace table inet t",
    "create": "create table inet t",
    "insert": "insert rule inet t c accept",
    "delete": "delete table inet t",
    "get": "get element inet t s { 1.2.3.4 }",
    "list": "list ruleset",
    "reset": "reset counters",
    "flush": "flush ruleset",
    "rename": "rename chain inet t c c2",
    "describe": "describe tcp dport",
    "import": "import ruleset json",
    "export": "export ruleset json",
    "destroy": "destroy table inet t",
    "monitor": "monitor",
    "bridge": "bridge t c accept",
    "arp": "arp t c accept",
    "ip": "ip t c accept",
    "ip6": "ip6 t c accept",
    "ct": "ct helper inet t h",
    "counter": "counter inet t c",
    "limit": "limit inet t l",
    "quota": "quota inet t q",
    "secmark": 'secmark inet t s "x"',
    "tunnel": "tunnel inet t overlay { id 42; }",
}


def test_first_level_references_and_runtime_match_bison():
    completed = subprocess.run(
        [sys.executable, str(FIRST_TOKENS_TOOL), "--check"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_keyword_sets_are_partitioned():
    groups = (
        SEPARATOR_KEYWORDS,
        COMMON_BLOCK_KEYWORDS,
        EXPLICIT_COMMAND_KEYWORDS,
        IMPLICIT_COMMAND_KEYWORDS,
        FAMILY_KEYWORDS,
    )
    assert set().union(*groups) == FIRST_TOKEN_KEYWORDS
    for index, group in enumerate(groups):
        for other in groups[index + 1 :]:
            assert not group & other
    assert IDENTIFIER_LOOKAHEADS == {"string", "last"}


def test_stale_first_level_png_fails_the_check(tmp_path):
    png = bytearray(FIRST_LEVEL_PNG.read_bytes())
    png[40] ^= 1
    stale_path = tmp_path / "stale.png"
    stale_path.write_bytes(png)
    completed = subprocess.run(
        [sys.executable, str(FIRST_TOKENS_TOOL), "--check", "--png", str(stale_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 1
    assert "PNG differs from the dispatcher diagram" in completed.stderr


@pytest.mark.parametrize(
    "prefix",
    [
        "", "\n", ";", "insert rule inet t c accept;", "delete rule inet t c handle 1;",
        "delete table t\n", "destroy table t;",
        "get element inet t s { 1 };", "list hooks ip;",
        "reset rules inet;", "flush ruleset inet;",
        "rename chain inet t c c2;", "import ruleset json;", "export vm json;",
        "describe tcp dport;", "monitor destroy rules json;",
        "tunnel inet t overlay { id 42; };",
    ],
)
def test_lark_first_level_accepts_exactly_the_bison_tokens(prefix):
    # The DOT check ties FIRST_TOKEN_KEYWORDS to Bison; compare actual LALR
    # lookaheads here so a new grammar branch cannot silently widen dispatch.
    parser = build_parser().parse_interactive(prefix)
    parser.exhaust_lexer()
    expected = {word.upper() for word in FIRST_TOKEN_KEYWORDS} | {"IDENT", "$END"}
    assert parser.accepts() == expected


def test_examples_cover_every_literal_first_token():
    assert set(FIRST_TOKEN_LINES) == FIRST_TOKEN_KEYWORDS - SEPARATOR_KEYWORDS


@pytest.mark.parametrize("value", sorted(FIRST_TOKEN_LINES))
def test_literal_first_token_dispatches_and_round_trips(value):
    sample = FIRST_TOKEN_LINES[value]
    # Also exercise the same statement after a keyword-specific command and
    # before a different top-level construct.
    source = f"destroy table t; {sample}\ninclude \"end.nft\"\n"
    _, generated = assert_round_trip(source)
    assert [item.value for item in first_statement_tokens(generated)] == [
        "destroy", value, "include",
    ]
    start_node, = parse_tree(sample).children
    if value in EXPLICIT_COMMAND_KEYWORDS:
        assert start_node.data == "command"
    elif value in FAMILY_KEYWORDS:
        assert start_node.data == "implicit_rule"
    else:
        assert start_node.data not in {"command", "implicit_rule"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("newline", KIND_SEPARATOR),
        ("semicolon", KIND_SEPARATOR),
        ("include", KIND_COMMON_BLOCK),
        ("redefine", KIND_COMMON_BLOCK),
        ("add", KIND_EXPLICIT_COMMAND),
        ("destroy", KIND_EXPLICIT_COMMAND),
        ("table", KIND_IMPLICIT_COMMAND),
        ("ct", KIND_IMPLICIT_COMMAND),
        ("inet", KIND_FAMILY),
        ("ip6", KIND_FAMILY),
    ],
)
def test_keyword_classification(value, expected):
    assert classify_first_token(value) == expected


def test_keyword_remains_an_identifier_in_other_positions():
    # In nft, keywords are contextual: "table" can also name a table.
    assert classify_first_token("my_table", is_identifier=True) == KIND_IDENTIFIER


@pytest.mark.parametrize("table_name", ["filter", "last"])
def test_identifier_lookaheads_start_shorthand_rules(table_name):
    source = f"{table_name} input accept"
    detected = first_token(source)
    assert detected is not None
    assert detected.kind == KIND_IDENTIFIER
    assert detected.value == table_name
    ast, generated = assert_round_trip(source)
    assert ast.statements[0].kind == "implicit_rule"
    assert generated == source + "\n"


def test_scanner_ignores_comments_strings_and_nested_blocks():
    source = """\
# table comment, not a statement
table inet filter {
    chain input {
        ip daddr 1.2.3.4 accept
        comment "set add delete"
    }
}
define message = "table chain rule"
include "ruleset.nft"
"""
    assert [token.value for token in first_statement_tokens(source)] == [
        "table",
        "define",
        "include",
    ]


def test_scanner_handles_semicolons_and_continuations():
    source = "define x = 1; table inet t; \\\n  include \"x.nft\"\n"
    assert [token.value for token in first_statement_tokens(source)] == [
        "define",
        "table",
        "include",
    ]


def test_separators_are_optional():
    values = [token.value for token in iter_first_tokens("table t\n")]
    assert values[0] == "table"
    assert "newline" in values
    assert "newline" not in [token.value for token in first_statement_tokens("table t\n")]


def test_cli_first_tokens_mode():
    completed = subprocess.run(
        [sys.executable, str(MAIN), "-", "--first-tokens"],
        input="table inet t\ninet t c accept\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    lines = completed.stdout.splitlines()
    assert lines == [
        "1:1\timplicit_command\ttable",
        "2:1\tfamily\tinet",
    ]


def test_cli_first_tokens_json_mode():
    completed = subprocess.run(
        [sys.executable, str(MAIN), "-", "--first-tokens", "--json"],
        input="table inet t\nunknown thing\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["source_name"] == "<stdin>"
    assert [entry["kind"] for entry in payload["first_tokens"]] == [
        KIND_IMPLICIT_COMMAND,
        KIND_IDENTIFIER,
    ]
