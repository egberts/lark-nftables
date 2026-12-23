"""Batch 20-01 forwards direct verdicts and wraps verdict maps."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import Verdict, VerdictMapExpression


@pytest.mark.parametrize("word", ["accept", "drop", "return", "continue", "jump last", "goto dest"])
def test_direct_verdict_owns_projected_value(word):
    text = f'rule inet t c counter {word} comment "audit"'
    result = parse_modular(text, "direct.nft")
    counter, stmt = result.rules[0].statements
    assert counter.verdict is None
    assert stmt.kind == "verdict_stmt"
    assert isinstance(stmt.verdict, Verdict)
    assert stmt.verdict is stmt.expressions[0] is result.expressions[-1]
    assert stmt.span == stmt.verdict.span
    assert text[stmt.span.column - 1:stmt.span.end_column - 1] == word


def test_named_map_concatenation_and_operand_spans():
    text = 'rule inet t c counter ip saddr . tcp dport vmap @actions comment "route"'
    result = parse_modular(text, "named.nft")
    rule, = result.rules
    count, stmt = rule.statements
    assert count.verdict is None and rule.comment == "route"
    assert stmt.kind == "verdict_stmt"
    expr = stmt.verdict
    assert isinstance(expr, VerdictMapExpression)
    assert expr.span == stmt.span
    assert expr.key_tokens == ("ip", "saddr", ".", "tcp", "dport")
    assert expr.mapping_tokens == ("@", "actions")
    for span, expected in [(expr.key_span, "ip saddr . tcp dport"),
                           (expr.mapping_span, "@actions"),
                           (expr.span, "ip saddr . tcp dport vmap @actions")]:
        assert span.source_name == "named.nft"
        assert text[span.column - 1:span.end_column - 1] == expected
    address, port, ref = stmt.expressions
    assert (address.key, port.key, ref.kind, ref.value) == (
        "IPHDR_SADDR", "TCPHDR_DPORT", "set", "actions")


def test_inline_map_is_one_statement_and_preserves_verdict_targets():
    text = "chain inet t c { tcp dport vmap { 80 : accept, 443 : jump web, }; drop; }"
    first, second = parse_modular(text).rules
    stmt, = first.statements
    assert isinstance(stmt.verdict, VerdictMapExpression)
    assert stmt.verdict.mapping_tokens == (
        "{", "80", ":", "accept", ",", "443", ":", "jump", "web", ",", "}")
    port, http, accept, https, jump = stmt.expressions
    assert (port.key, http.value, accept.code, https.value, jump.code) == (
        "TCPHDR_DPORT", "80", 1, "443", -3)
    assert jump.target.value == "web"
    assert second.statements[0].verdict.name == "drop"


def test_map_and_direct_verdict_keep_variable_bindings():
    result = parse_modular('define actions = @choices\ndefine dest = "nextchain"\n'
                           'rule inet t c meta l4proto vmap $actions\nrule inet t c goto $dest')
    mapped, direct = (rule.statements[0] for rule in result.rules)
    assert mapped.verdict.mapping_tokens == ("$", "actions")
    assert mapped.expressions[-1].value is result.variables[0]
    assert direct.verdict.target.value is result.variables[1]


def test_unbound_map_reference():
    with pytest.raises(SemanticError, match="unknown identifier"):
        parse_modular("rule inet t c tcp dport vmap $undefined_actions")


@pytest.mark.parametrize("body", [
    "vmap @choices", "tcp dport vmap $missing", "tcp dport vmap", "tcp dport vmap {}", "tcp dport vmap choices",
    "tcp dport vmap { 80 : 123 }", "tcp dport vmap { 80 accept }", "goto", "jump",
])
def test_invalid_verdict_statement(body):
    with pytest.raises(UnexpectedInput):
        parse_modular("rule inet t c " + body)


def test_nested_verdict_map_include_round_trip(tmp_path):
    child = tmp_path / "verdict.nft"
    child.write_text("jump { tcp dport vmap { 80 : accept, 443 : goto secure }; return; }")
    result = parse_modular('chain inet t c { include "verdict.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assert outer.verdict is None and not outer.expressions
    mapped, direct = (rule.statements[0] for rule in outer.rules)
    assert mapped.verdict.mapping_span.source_name == str(child)
    assert direct.verdict.name == "return"
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    nested = reparsed.rules[0].statements[0].rules
    assert nested[0].statements[0].verdict.mapping_tokens == mapped.verdict.mapping_tokens
    assert nested[1].statements[0].verdict.code == -5


def test_meter_owns_verdict_statement():
    rule, = parse_modular("rule inet t c meter traffic { ip saddr drop }").rules
    meter, = rule.statements
    assert meter.verdict is None
    assert meter.inner.verdict.name == "drop"
