"""Batch 50-05 primary RHS values, operators and metadata statements."""
import pytest
from lark import UnexpectedInput

from nftables_lark import parse_modular
from nftables_lark.modular import CtExpression, RangeExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "rhs.nft").rules[0].statements[0]


@pytest.mark.parametrize("name,number", [
    ("tcp", 6), ("udp", 17), ("udplite", 136), ("esp", 50), ("ah", 51),
    ("icmp", 1), ("igmp", 2), ("icmpv6", 58), ("gre", 47), ("comp", 108),
    ("dccp", 33), ("sctp", 132), ("redirect", 5),
])
def test_primary_rhs_constants(name, number):
    prefix = "icmp type " if name == "redirect" else "meta l4proto "
    stmt = statement(prefix + name)
    value = stmt.match.right
    assert value is stmt.expressions[-1]
    assert (value.kind, value.value, value.bits, value.byteorder) == ("constant", number, 8, "host")
    assert value.datatype == ("icmp_type" if name == "redirect" else "inet_proto")
    assert value.span.end_column - value.span.column == len(name)


def test_protocol_set_distinguishes_quoted_symbols():
    stmt = statement('meta l4proto { tcp, "tcp", udp }')
    keys = [item.key for item in stmt.match.right.elements]
    assert [(key.kind, key.value) for key in keys] == [
        ("constant", 6), ("symbol", "tcp"), ("constant", 17),
    ]


@pytest.mark.parametrize("op,expected", [
    ("eq", "EQ"), ("ne", "NEQ"), ("lt", "LT"), ("gt", "GT"),
    ("ge", "GTE"), ("le", "LTE"), ("!", "NEG"),
])
def test_rhs_relational_aliases(op, expected):
    match = statement(f"meta mark {op} 1").match
    assert match.op == "OP_" + expected
    assert match.expression_span == match.operator_span


def test_rhs_precedence_and_grouping():
    stmt = statement("meta mark == (1 | 2) ^ 3 xor 4 or 5 & 6")
    expr = stmt.match.right
    assert (expr.op, expr.left.op, expr.left.left.op) == ("OP_OR", "OP_XOR", "OP_XOR")
    assert (expr.left.left.left.op, expr.right.op) == ("OP_OR", "OP_AND")
    assert expr.left.left.left.left is stmt.expressions[1]


def test_rhs_concatenation_locations():
    body = "meta mark == tcp . 1-3 . udp"
    value = statement(body).match.right
    first, middle, last = value.parts
    assert (first.value, last.value) == (6, 17)
    assert isinstance(middle, RangeExpression)
    assert value.part_spans[1] == middle.span
    assert value.part_spans[2].column == value.dot_spans[1].column
    assert value.part_spans[2].end_column == last.span.end_column


@pytest.mark.parametrize("body", ["meta mark set 3", "mark set 3", "meta mark set ct mark"])
def test_meta_assignment(body):
    stmt = statement(body)
    assert stmt.meta.kind == "meta"
    assert stmt.meta.key == stmt.meta_key == "NFT_META_MARK"
    assert stmt.meta.value is stmt.statement_values[0]
    assert stmt.meta.span == stmt.span


def test_secmark_dispatch_uses_outer_expression():
    direct = statement("meta secmark set ct secmark").meta
    assert direct.kind == "meta" and isinstance(direct.value, CtExpression)
    assert direct.object_type is None
    for rhs in ('"packet_label"', "ct mark & 1"):
        stmt = statement("meta secmark set " + rhs)
        assert stmt.meta.kind == "objref"
        assert stmt.meta.object_type == "NFT_OBJECT_SECMARK"
        assert stmt.meta.value is stmt.statement_values[0]


@pytest.mark.parametrize("body", ["flow add @ft", 'flow offload @"ft"'])
def test_flow_aliases(body):
    stmt = statement(body)
    assert (stmt.meta.kind, stmt.meta.flowtable) == ("flow_offload", "ft")
    assert stmt.meta.key is stmt.meta.value is None


def test_notrack_in_anonymous_chain():
    outer = statement("jump { notrack accept; }")
    first, second = outer.rules[0].statements
    assert first.meta.kind == "notrack"
    assert first.meta.key is first.meta.value is None
    assert outer.meta is second.meta is None


@pytest.mark.parametrize("body", ["flow add @", "flow offload ft", "meta mark set", "meta mark == 1 ^"])
def test_incomplete_rhs_and_meta(body):
    with pytest.raises(UnexpectedInput):
        statement(body)
