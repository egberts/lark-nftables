"""Batch 50-01 structured statement values and verdict maps."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import (
    BinaryExpression, ConcatExpression, MapExpression, VerdictMapSet,
)


def assignment(rhs):
    result = parse_modular("rule inet t c meta mark set " + rhs, "values.nft")
    stmt, = result.rules[0].statements
    value, = stmt.statement_values
    return stmt, value


@pytest.mark.parametrize("spec", [
    '"symbol"', "0x10", "exists", "meta mark", "rt classid", "tunnel id",
    "ct mark", "numgen inc mod 5", "tcp dport", "ip", "socket mark",
    "fib saddr oif", "osf name", "(meta mark)",
])
def test_primary_statement_forwarding(spec):
    stmt, value = assignment(spec)
    assert value is stmt.expressions[-1]
    assert value.span.source_name == "values.nft"


@pytest.mark.parametrize("spec", ["symhash mod 4", "jhash ip saddr mod 8 seed 42"])
def test_hash_primary_projects_parameters(spec):
    _, value = assignment(spec)
    assert (value.modulus, value.seed) == ((4, 0) if spec.startswith("symhash") else (8, 42))


@pytest.mark.parametrize("operator,op", [
    ("<<", "OP_LSHIFT"), ("lshift", "OP_LSHIFT"), (">>", "OP_RSHIFT"),
    ("rshift", "OP_RSHIFT"), ("&", "OP_AND"), ("and", "OP_AND"),
    ("^", "OP_XOR"), ("xor", "OP_XOR"), ("|", "OP_OR"), ("or", "OP_OR"),
])
def test_binary_spelling_and_span(operator, op):
    rhs = f"meta mark {operator} 0xff"
    stmt, value = assignment(rhs)
    assert isinstance(value, BinaryExpression) and value.op == op
    assert (value.left, value.right) == stmt.expressions
    text = "rule inet t c meta mark set " + rhs
    assert text[value.span.column - 1:value.span.end_column - 1] == rhs
    assert text[value.operator_span.column - 1:value.operator_span.end_column - 1] == operator


def test_precedence_associativity_and_parentheses():
    _, value = assignment("1 | 2 ^ 3 & 4 << 5 >> 6")
    assert (value.op, value.right.op, value.right.right.op) == ("OP_OR", "OP_XOR", "OP_AND")
    shift = value.right.right.right
    assert (shift.op, shift.left.op, shift.right.value) == ("OP_RSHIFT", "OP_LSHIFT", "6")
    _, value = assignment("(1 | 2) & 3")
    assert (value.op, value.left.op, value.right.value) == ("OP_AND", "OP_OR", "3")


def test_concatenation_flattens_and_keeps_native_locations():
    rhs = "meta mark & 3 . ip saddr . tcp dport"
    stmt, value = assignment(rhs)
    assert isinstance(value, ConcatExpression)
    assert value.parts[0].op == "OP_AND"
    assert value.parts[1:] == stmt.expressions[-2:]
    text = "rule inet t c meta mark set " + rhs
    assert [text[s.column - 1:s.end_column - 1] for s in value.part_spans] == [
        "meta mark & 3", "ip saddr", ". tcp dport"]
    assert [text[s.column - 1:s.end_column - 1] for s in value.dot_spans] == [".", "."]


def test_assignment_map_forwards_set_and_reference():
    stmt, named = assignment("ip saddr . tcp dport map @marks")
    assert isinstance(named, MapExpression)
    assert named.key.parts == stmt.expressions[:2]
    assert named.mappings is stmt.expressions[-1]
    _, inline = assignment("tcp dport map { 80 : 1, 443 : 2 }")
    assert inline.mappings.data == "set_expr"


def test_verdict_map_entry_order_metadata_and_locations():
    text = ("rule inet t c tcp dport vmap { 80 counter timeout 1s : accept,"
            " 443 : jump secure, * : drop, }")
    result = parse_modular(text)
    stmt, = result.rules[0].statements
    value = stmt.verdict
    assert value.key is stmt.expressions[0]
    assert isinstance(value.mappings, VerdictMapSet)
    assert value.mappings.span == value.mapping_span
    entries = value.mappings.entries
    assert [entry.verdict.name for entry in entries] == ["accept", "jump", "drop"]
    assert entries[1].verdict.target.value == "secure"
    assert entries[0].key is stmt.expressions[1]
    assert entries[0].verdict is stmt.expressions[2]
    assert entries[0].stateful == result.stateful
    assert entries[0].element_tokens == ("80", "counter", "timeout", "1s")
    assert entries[2].key.kind == "wildcard"
    assert not entries[1].stateful and stmt.stateful is None
    span = entries[0].span
    assert text[span.column - 1:span.end_column - 1] == "80 counter timeout 1s"
    assert text[value.mapping_span.column - 1:value.mapping_span.end_column - 1].endswith(", }")


def test_verdict_map_concatenated_lookup_and_member_key():
    stmt, = parse_modular("rule inet t c ip saddr . tcp dport vmap "
                          "{ 192.0.2.1 . 80 : goto web }").rules[0].statements
    assert stmt.verdict.key.parts == stmt.expressions[:2]
    entry, = stmt.verdict.mappings.entries
    assert [part.value for part in entry.key.parts] == ["192.0.2.1", "80"]
    assert entry.verdict.target.value == "web"


def test_named_and_bound_verdict_maps():
    result = parse_modular("define choices = @actions\nrule inet t c meta mark & 3 vmap $choices\n"
                           "rule inet t c meta l4proto vmap @actions")
    bound, named = (rule.statements[0] for rule in result.rules)
    assert bound.verdict.key.op == "OP_AND"
    assert bound.verdict.mappings.value is result.variables[0]
    assert named.verdict.mappings is named.expressions[-1]


@pytest.mark.parametrize("rhs", ["1 <<", "1 .", "(1 | 2", "1 & | 3", "1 map"])
def test_invalid_assignment_neighbors(rhs):
    with pytest.raises(UnexpectedInput):
        assignment(rhs)


def test_included_anonymous_chain_round_trip(tmp_path):
    child = tmp_path / "ops.nft"
    child.write_text("jump { meta mark set (meta mark & 3) << 1 tcp dport vmap { 80 : accept }; }")
    result = parse_modular('chain inet t c { include "ops.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assign, mapped = outer.rules[0].statements
    assert not outer.statement_values
    assert assign.statement_values[0].operator_span.source_name == str(child)
    assert mapped.verdict.mappings.entries[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    assign, mapped = again.rules[0].statements[0].rules[0].statements
    assert assign.statement_values[0].left.op == "OP_AND"
    assert mapped.verdict.mappings.entries[0].verdict.code == 1
