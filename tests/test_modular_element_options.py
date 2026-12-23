"""Batch 50-04 set element attributes and relational RHS actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import BinaryExpression, ListExpression, SetExpression


def elements(body):
    return parse_modular("add element inet t s { " + body + " }", "items.nft").set_expressions[0].elements


def test_element_options_and_defaults():
    first, second = elements('1 timeout 2m3s expires 500ms comment "first item", 2')
    assert (first.timeout, first.expiration, first.comment) == (123000, 500, "first item")
    assert first.comment_span.source_name == "items.nft"
    assert first.comment_span.end_column - first.comment_span.column == len('"first item"')
    assert (second.timeout, second.expiration, second.comment, second.stateful) == (0, 0, None, ())
    assert second.options is second.comment_span is None


@pytest.mark.parametrize("spec,timeout,expiration", [
    ("timeout never", 2**64 - 1, 0),
    ("timeout 1s timeout 2ms", 2, 0),
    ("expires 1m expires 2s timeout 1h", 3600000, 2000),
    ("timeout never timeout 0ms", 0, 0),
])
def test_element_time_assignment(spec, timeout, expiration):
    item, = elements("1 " + spec)
    assert (item.timeout, item.expiration) == (timeout, expiration)


@pytest.mark.parametrize("source", [
    "add element inet t s { 1 expires never }",
    "rule inet t c tcp dport vmap { 80 expires never : drop }",
    "set inet t s { type inet_service; timeout never; }",
])
def test_never_is_specific_to_element_timeout(source):
    with pytest.raises(SemanticError, match="wrong time format") as error:
        parse_modular(source)
    span = error.value.span
    assert source[span.column - 1:span.end_column - 1] == "never"


@pytest.mark.parametrize("source", [
    'add element inet t s { 1 comment "" timeout 2s comment "again" }',
    'rule inet t c tcp dport vmap { 80 comment "a" comment "again" : drop }',
])
def test_duplicate_comment_reports_second_clause(source):
    with pytest.raises(SemanticError, match="statement is duplicated") as error:
        parse_modular(source, "duplicate.nft")
    span = error.value.span
    assert span.source_name == "duplicate.nft"
    assert source[span.column - 1:span.end_column - 1] == 'comment "again"'


def test_element_comment_utf8_limit():
    comment = "é" * 64
    item, = elements(f'1 comment "{comment}"')
    assert item.comment == comment
    with pytest.raises(SemanticError, match="comment too long") as error:
        elements(f'1 comment "{comment}a"')
    span = error.value.span
    assert span.end_column - span.column == 67


def test_all_stateful_statements_splice_around_options():
    result = parse_modular('add element inet t s { 1 counter packets 2 limit rate 4/minute'
                           ' timeout 1s comment "keep" ct count over 5 quota 2 kbytes last used 7s'
                           ' : accept, 2 : drop }')
    first, second = result.set_expressions[0].elements
    assert first.stateful == result.stateful
    counter, limit, count, quota, last = first.stateful
    assert (counter.packets, limit.unit, count.count, quota.bytes, last.used) == (2, 60, 5, 2048, 7000)
    assert (first.key.value.name, first.timeout, first.comment) == ("accept", 1000, "keep")
    assert second.stateful == () and second.comment is None


def test_verdict_map_with_element_options():
    source = ('rule inet t c tcp dport vmap { 80 counter timeout never expires 2s'
              ' comment "web" last used never : jump web, * : drop }')
    result = parse_modular(source)
    stmt, = result.rules[0].statements
    first, fallback = stmt.verdict.mappings.entries
    assert (first.timeout, first.expiration, first.comment) == (2**64 - 1, 2000, "web")
    assert first.stateful == result.stateful and len(first.stateful) == 2
    assert first.verdict.target.value == "web" and fallback.comment is None
    assert source[first.key_span.column - 1:first.key_span.end_column - 1] == "80"


@pytest.mark.parametrize("op", ["", "!= "])
@pytest.mark.parametrize("value", ["syn", "syn,ack"])
@pytest.mark.parametrize("mask", ["", " / syn,ack,rst"])
def test_eight_relational_alternatives(op, value, mask):
    source = "rule inet t c tcp flags " + op + value + mask
    stmt, = parse_modular(source).rules[0].statements
    match = stmt.match
    assert match.op == ("OP_NEQ" if op else "OP_IMPLICIT")
    assert match.span == stmt.span
    if op and not mask:
        assert match.expression_span == match.operator_span
    else:
        assert match.expression_span == stmt.span
    if mask:
        assert match.left.op == "OP_AND" and match.left.left is stmt.expressions[0]
        bits = match.left.right
        assert bits.op == bits.right.op == "OP_OR"
        assert (bits.left.value, bits.right.left.value, bits.right.right.value) == ("rst", "syn", "ack")
        assert source[bits.span.column - 1:bits.span.end_column - 1] == "syn,ack,rst"
        if "," in value:
            assert match.right.op == "OP_OR"
            assert (match.right.left.value, match.right.right.value) == ("syn", "ack")
    else:
        assert match.left is stmt.expressions[0]
        if "," in value:
            assert isinstance(match.right, ListExpression)
            assert match.right.items == stmt.expressions[1:]
    if "," not in value:
        assert match.right is stmt.expressions[1]


def test_initializer_list_extends_span_and_preserves_order():
    text = "define states = established,related,invalid,related\n"
    result = parse_modular(text)
    listing, = result.initializer_values
    assert isinstance(listing, ListExpression)
    assert listing.items == result.expressions
    assert [x.value for x in listing.items] == ["established", "related", "invalid", "related"]
    assert text[listing.span.column - 1:listing.span.end_column - 1] == text.split(" = ")[1].strip()
    assert [text[s.column - 1:s.end_column - 1] for s in listing.comma_spans] == [","] * 3


@pytest.mark.parametrize("op,expected", [
    ("<<", "OP_LSHIFT"), ("lshift", "OP_LSHIFT"), (">>", "OP_RSHIFT"),
    ("rshift", "OP_RSHIFT"), ("&", "OP_AND"), ("and", "OP_AND"),
])
def test_rhs_binary_operators(op, expected):
    result = parse_modular(f"rule inet t c meta mark == 8 {op} 1")
    right = result.rules[0].statements[0].match.right
    assert isinstance(right, BinaryExpression) and right.op == expected
    assert (right.left, right.right) == result.expressions[1:]


def test_rhs_forwarding_and_precedence():
    result = parse_modular("rule inet t c meta mark 7 & 1 << 3 >> 2\n"
                           "rule inet t c tcp sport { 22, 80 }\nrule inet t c tcp dport @ports")
    expr, literal, ref = (rule.statements[0].match.right for rule in result.rules)
    assert (expr.op, expr.right.op, expr.right.left.op) == ("OP_AND", "OP_RSHIFT", "OP_LSHIFT")
    assert isinstance(literal, SetExpression) and literal is result.set_expressions[0]
    assert ref is result.expressions[-1] and ref.kind == "set"


@pytest.mark.parametrize("body", ["1 timeout", "1 expires", '1 comment', "1 counter timeout 1s :"])
def test_invalid_element_neighbors(body):
    with pytest.raises(UnexpectedInput):
        elements(body)


def test_included_chain_preserves_options_and_mask_through_emission(tmp_path):
    child = tmp_path / "matches.nft"
    child.write_text('jump { tcp flags syn / syn,ack tcp dport { 80 timeout 2s comment "web" } accept; }')
    result = parse_modular('chain inet t c { include "matches.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    first, second, _ = result.rules[0].statements[0].rules[0].statements
    assert first.match.left.operator_span.source_name == str(child)
    assert second.match.right.elements[0].comment_span.source_name == str(child)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    first, second, _ = again.rules[0].statements[0].rules[0].statements
    assert first.match.left.right.op == "OP_OR"
    item, = second.match.right.elements
    assert (item.timeout, item.comment) == (2000, "web")
