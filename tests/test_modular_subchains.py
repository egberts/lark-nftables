"""Batch 80-01 anonymous chains, object references and stateful lists."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import MapExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "actions.nft").rules[0].statements[0]


@pytest.mark.parametrize("prefix,kind", [
    ("counter name", "COUNTER"), ("limit name", "LIMIT"), ("quota name", "QUOTA"),
    ("synproxy name", "SYNPROXY"), ("tunnel name", "TUNNEL"),
    ("ct timeout set", "CT_TIMEOUT"), ("ct expectation set", "CT_EXPECT"),
    ("ct count name", "CONNLIMIT"),
])
def test_object_reference(prefix, kind):
    stmt = statement(prefix + ' "item"')
    ref = stmt.objref
    assert ref.object_type == "NFT_OBJECT_" + kind
    assert ref.expr is stmt.statement_values[0] is stmt.expressions[0]
    assert ref.expr.value == "item"
    assert ref.span == stmt.span
    assert stmt.stateful is stmt.ct is stmt.synproxy is None


def test_reference_binding_and_lookup():
    result = parse_modular('define target = "hits"\nrule inet t c counter name $target')
    stmt = result.rules[0].statements[0]
    assert stmt.objref.expr.value is result.variables[0]
    lookup = statement('quota name ip saddr map { 192.0.2.1 : "local" }')
    assert isinstance(lookup.objref.expr, MapExpression)
    assert lookup.objref.expr is lookup.statement_values[0]


def test_unknown_object_variable():
    with pytest.raises(SemanticError):
        statement("counter name $absent")


@pytest.mark.parametrize("name,code", [("jump", -3), ("goto", -4)])
@pytest.mark.parametrize("contents", ["", ";;", " accept;"])
def test_anonymous_chain_location(name, code, contents):
    body = name + " {" + contents + "}"
    stmt = statement(body)
    chain = stmt.chain
    assert chain.rules is stmt.rules
    assert len(chain.rules) == int("accept" in contents)
    assert chain.expr.name == name and chain.expr.code == code
    assert chain.expr.target is None and chain.expr.chain_id == chain.chain_id
    assert chain.expr.span == chain.span == stmt.span
    assert stmt.verdict is None
    span = chain.block_span
    assert span.column == stmt.span.column + body.index("{") + 1
    assert span.end_column - span.column == len(contents)


def test_nested_chain_ids_and_direct_rule_order():
    result = parse_modular("rule inet t c jump { ; goto { drop; }; accept; }\n"
                           "rule inet t c goto { return; }")
    outer, sibling = [rule.statements[0].chain for rule in result.rules]
    child, accept = outer.rules
    inner = child.statements[0].chain
    assert (outer.chain_id, inner.chain_id, sibling.chain_id) == (1, 2, 3)
    assert inner.rules[0].statements[0].verdict.name == "drop"
    assert accept.statements[0].verdict.name == "accept"
    assert statement("jump named").chain is None
    assert statement("jump {}").chain.chain_id == 1


@pytest.mark.parametrize("body", [
    "update @seen { ip saddr counter packets 2 last used 3s counter packets 4 }",
    "add @hits { ip saddr counter packets 2 last used 3s counter packets 4 : 1 }",
])
def test_stateful_list_is_local_and_ordered(body):
    result = parse_modular("rule inet t c counter " + body + " accept")
    first, update, last = result.rules[0].statements
    assert first.stateful is result.stateful[0]
    assert first.stateful_list == last.stateful_list == ()
    assert update.stateful is None
    a, b, c = update.stateful_list
    assert (a.packets, b.used, c.packets) == (2, 3000, 4)
    assert all(x is y for x, y in zip(update.stateful_list, result.stateful[1:], strict=True))


def test_included_chain_round_trip(tmp_path):
    child = tmp_path / "actions.nft"
    child.write_text('jump { counter name "hits"; add @seen { ip saddr counter }; }')
    result = parse_modular('chain inet t c { include "actions.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer = result.rules[0].statements[0]
    assert not outer.stateful_list and outer.objref is None
    assert outer.chain.block_span.source_name == str(child)
    assert outer.rules[0].statements[0].objref.span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    ref, update = again.rules[0].statements[0].chain.rules
    assert ref.statements[0].objref.expr.value == "hits"
    assert update.statements[0].stateful_list == again.stateful


@pytest.mark.parametrize("body", ["jump { drop }", "ct timeout set", "counter name", "goto {"])
def test_incomplete_statement(body):
    with pytest.raises(UnexpectedInput):
        statement(body)
