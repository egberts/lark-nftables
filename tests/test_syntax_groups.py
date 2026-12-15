"""Grouped syntax-acceptance and round-trip tests for the expanded grammar."""
from __future__ import annotations

from pathlib import Path

import pytest
from lark.exceptions import UnexpectedInput

from nftables_lark import emit, parse

from helpers import assert_round_trip

FIXTURES = Path(__file__).with_name("fixtures")

FIXTURE_NAMES = sorted(path.name for path in FIXTURES.glob("*.nft"))


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_fixture_parses_and_round_trips(name):
    source = (FIXTURES / name).read_text(encoding="utf-8")
    ast, generated = assert_round_trip(source)
    assert ast.tables or ast.statements
    assert generated.strip()


def test_baseline_constructs_are_preserved():
    source = """table inet filter {
        chain input {
            type filter hook input priority 0;
            policy drop;
            iifname "lo" accept
            ct state established,related accept
            ip saddr 192.0.2.0/24 drop
            counter
        }
    }
    """
    ast, _ = assert_round_trip(source)
    chain = ast.tables[0].chains[0]
    assert [option.kind for option in chain.options] == ["type", "policy"]
    assert [rule.tokens for rule in chain.rules] == [
        ["iifname", '"lo"', "accept"],
        ["ct", "state", "established", ",", "related", "accept"],
        ["ip", "saddr", "192.0.2.0/24", "drop"],
        ["counter"],
    ]


def test_declarations_are_structured():
    source = (FIXTURES / "declarations.nft").read_text(encoding="utf-8")
    ast, _ = assert_round_trip(source)
    table = ast.tables[0]
    assert table.name == "filter"
    assert [decl.name for decl in table.sets] == ["trusted", "ports"]
    assert [decl.name for decl in table.flowtables] == ["f"]
    assert [(decl.kind, decl.name) for decl in table.objects] == [
        ("counter", "c1"), ("quota", "q1"), ("limit", "l1")
    ]
    assert [option.tokens for option in table.options] == [["flags", "dormant"]]


def test_commands_and_defines_are_preserved():
    source = (FIXTURES / "commands.nft").read_text(encoding="utf-8")
    ast, generated = assert_round_trip(source)
    kinds = [statement.kind for statement in ast.statements]
    assert kinds[:2] == ["define_cmd", "include_cmd"]
    assert kinds[-1] == "undefine_cmd"
    assert any(tokens[:3] == ["add", "rule", "inet"] for tokens in
               (statement.tokens for statement in ast.statements))
    assert "define x = 1" in generated
    assert "add element inet demo s {1.2.3.4, 5.6.7.8}" in generated


def test_expression_groups_round_trip():
    source = (FIXTURES / "expressions.nft").read_text(encoding="utf-8")
    ast, _ = assert_round_trip(source)
    rules = ast.tables[0].chains[0].rules
    assert len(rules) == 15
    assert rules[0].tokens[:3] == ["ip", "saddr", "1.2.3.4"]
    assert any(tokens[0] == "fib" for tokens in (rule.tokens for rule in rules))
    assert any(tokens[0] == "osf" for tokens in (rule.tokens for rule in rules))
    assert any(tokens[0] == "numgen" for tokens in (rule.tokens for rule in rules))


def test_stateful_statement_groups_round_trip():
    source = (FIXTURES / "statements.nft").read_text(encoding="utf-8")
    ast, _ = assert_round_trip(source)
    rules = ast.tables[0].chains[0].rules
    first_tokens = [rule.tokens[0] for rule in rules]
    for keyword in ("ct", "iifname", "ip", "tcp", "log", "limit", "quota", "reject", "jump"):
        assert keyword in first_tokens


def test_generated_output_is_stable():
    source = (FIXTURES / "declarations.nft").read_text(encoding="utf-8")
    first = emit(parse(source))
    second = emit(parse(first))
    assert first == second


@pytest.mark.parametrize("source", [
    "table inet t { chain c { ip saddr } }",       # lone expression is syntax-only
    "table inet t { chain c { totally_unknown syntax } }",
])
def test_permissive_syntax_still_round_trips(source):
    assert_round_trip(source)


def test_malformed_syntax_is_rejected():
    with pytest.raises(UnexpectedInput):
        parse("table inet t { chain c { accept }")
    with pytest.raises(UnexpectedInput):
        parse("table inet t { chain c { %%% } }")
