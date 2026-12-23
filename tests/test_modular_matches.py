"""Batch 50-02 statement maps, prefixes, ranges and match expressions."""
import pytest
from lark import Tree, UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import (
    BinaryExpression, MapExpression, MatchExpression, PrefixExpression, RangeExpression,
    SymbolRangeExpression,
)


def rule_statement(body):
    result = parse_modular("rule inet t c " + body, "match.nft")
    stmt, = result.rules[0].statements
    return stmt


@pytest.mark.parametrize("length,expected", [
    ("0", 0), ("24", 24), ("010", 8), ("0x100000002", 2),
    ("18446744073709551615", 0xffffffff),
])
def test_statement_prefix(length, expected):
    body = f"meta mark set (meta mark & 255) / {length}"
    stmt = rule_statement(body)
    value, = stmt.statement_values
    assert isinstance(value, PrefixExpression)
    assert value.prefix.op == "OP_AND" and value.prefix_len == expected
    assert value.prefix.left is stmt.expressions[0]
    text = "rule inet t c " + body
    assert text[value.span.column - 1:value.span.end_column - 1] == body.removeprefix("meta mark set ")
    assert text[value.length_span.column - 1:value.length_span.end_column - 1] == length
    assert value.length_span.source_name == "match.nft"


def test_statement_prefix_invalid_unsigned_token():
    text = "rule inet t c meta mark set 1/18446744073709551616"
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == str(2**64)


def test_range_endpoints_and_forwarding():
    stmt = rule_statement("ct mark set (meta mark & 3) - (ct mark | 8)")
    value, = stmt.statement_values
    assert isinstance(value, RangeExpression)
    assert (value.left.op, value.right.op) == ("OP_AND", "OP_OR")
    assert value.left.left is stmt.expressions[0]
    assert value.right.right is stmt.expressions[-1]
    direct = rule_statement("meta mark set ct mark")
    assert direct.statement_values[0] is direct.expressions[0]
    listing = rule_statement("meta mark set foo,bar").statement_values[0]
    assert listing.data == "list_stmt_expr"


def test_assignment_map_preserves_bound_reference():
    result = parse_modular("define marks = @values\nrule inet t c meta mark set ip saddr map $marks")
    stmt, = result.rules[0].statements
    value, = stmt.statement_values
    assert isinstance(value, MapExpression)
    assert value.key is stmt.expressions[0] and value.mappings is stmt.expressions[1]
    assert value.mappings.value is result.variables[0]
    assert stmt.match is None


@pytest.mark.parametrize("selector", [
    "tcp sport", "frag frag-off", "exthdr dst", "meta mark", "tunnel id",
    "socket mark", "rt classid", "ct mark", "numgen inc mod 8", "fib saddr oif",
    "osf name", "ipsec in spi", "0x10", '"name"', "(meta mark)",
])
def test_match_forwards_primary(selector):
    stmt = rule_statement(selector + " == 1")
    assert isinstance(stmt.match, MatchExpression)
    assert stmt.match.left is stmt.expressions[0]
    assert stmt.match.right is stmt.expressions[-1]
    assert stmt.match.span == stmt.span
    assert not stmt.statement_values


def test_hash_selector_retains_hash_subtree():
    stmt = rule_statement("jhash ip saddr mod 4 == 1")
    assert isinstance(stmt.match.left, Tree) and stmt.match.left.data == "hash_expr"
    assert stmt.match.right is stmt.expressions[-1]


@pytest.mark.parametrize("operator,op", [
    ("", "OP_IMPLICIT"), ("==", "OP_EQ"), ("!=", "OP_NEQ"), ("ne", "OP_NEQ"),
    ("<", "OP_LT"), (">", "OP_GT"), ("<=", "OP_LTE"), (">=", "OP_GTE"), ("not", "OP_NEG"),
])
def test_match_operators(operator, op):
    body = f"meta mark {operator} 7"
    match = rule_statement(body).match
    assert match.op == op
    if operator:
        span = match.operator_span
        assert ("rule inet t c " + body)[span.column - 1:span.end_column - 1] == operator
    else:
        assert match.operator_span is None


@pytest.mark.parametrize("operator,op", [
    ("<<", "OP_LSHIFT"), (">>", "OP_RSHIFT"), ("and", "OP_AND"),
    ("xor", "OP_XOR"), ("or", "OP_OR"),
])
def test_match_binary_actions(operator, op):
    stmt = rule_statement(f"meta mark {operator} 3 == 1")
    left = stmt.match.left
    assert isinstance(left, BinaryExpression) and left.op == op
    assert (left.left, left.right, stmt.match.right) == stmt.expressions


def test_match_precedence_and_left_associativity():
    match = rule_statement("(meta mark | 1) ^ 2 & 3 << 4 >> 5 == 6").match
    assert (match.left.op, match.left.left.op, match.left.right.op) == ("OP_XOR", "OP_OR", "OP_AND")
    shift = match.left.right.right
    assert (shift.op, shift.left.op) == ("OP_RSHIFT", "OP_LSHIFT")
    assert match.right.value == "6"


def test_describe_primary_preserves_grouped_operators():
    result = parse_modular("describe (meta mark & 3)\ndescribe ip saddr")
    grouped, simple = result.commands
    assert grouped.expression.op == "OP_AND"
    assert grouped.expression.left is result.expressions[0]
    assert simple.expression is result.expressions[-1]


def test_literal_assignment_range_is_not_a_symbol_range():
    value, = rule_statement("meta mark set 80-90").statement_values
    assert type(value) is RangeExpression
    assert (value.left.value, value.right.value) == ("80", "90")


def test_match_prefix_range_and_mask_forms_are_distinct():
    prefix = rule_statement("ip saddr 192.0.2.0/24").match.right
    assert isinstance(prefix, PrefixExpression) and prefix.prefix_len == 24
    ports = rule_statement("tcp dport 80-90").match.right
    assert isinstance(ports, SymbolRangeExpression)
    assert (ports.left.value, ports.right.value) == ("80", "90")
    masked = rule_statement("tcp flags syn / syn,ack").match
    assert masked.left.op == "OP_AND" and masked.left.right.op == "OP_OR"
    assert masked.right.value == "syn"


@pytest.mark.parametrize("body", [
    "meta mark set 1/", "ct mark set 1 -", "meta mark set 1 map",
    "meta mark == ", "meta mark << == 1", "tcp dport & 1",
])
def test_invalid_expression_neighbors(body):
    with pytest.raises(UnexpectedInput):
        rule_statement(body)


def test_nested_match_and_assignment_round_trip(tmp_path):
    child = tmp_path / "match.nft"
    child.write_text("jump { meta mark & 3 == 2 ct mark set 1-5 accept; }")
    result = parse_modular('chain inet t c { include "match.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    match, assign, verdict = outer.rules[0].statements
    assert outer.match is assign.match is verdict.match is None
    assert match.match.left.operator_span.source_name == str(child)
    assert assign.statement_values[0].span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    match, assign, _ = again.rules[0].statements[0].rules[0].statements
    assert match.match.left.op == "OP_AND" and match.match.right.value == "2"
    assert assign.statement_values[0].right.value == "5"
