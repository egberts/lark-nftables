"""Batch 10-01 — base productions on the numbered grammar path."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


def test_ordered_statements_and_source_locations():
    text = 'add rule inet t c ip saddr 192.0.2.1 counter log prefix "ok" accept comment "audit"'
    rule, = parse_modular(text, "source.nft").rules
    assert (rule.family, rule.table, rule.chain, rule.command) == ("inet", "t", "c", "add")
    assert rule.num_stmts == 4
    assert [s.kind for s in rule.statements] == [
        "match_stmt", "counter_stmt", "log_stmt", "verdict_stmt",
    ]
    assert rule.statements[2].tokens == ("log", "prefix", '"ok"')
    assert rule.comment == "audit"
    assert rule.tokens[-2:] == ["comment", '"audit"']
    for item in rule.statements:
        assert item.span.source_name == "source.nft"
        assert text[item.span.column-1:item.span.end_column-1] == " ".join(item.tokens)
    assert text[rule.span.column-1:rule.span.end_column-1] == 'ip saddr 192.0.2.1 counter log prefix "ok" accept'
    assert text[rule.comment_span.column-1:rule.comment_span.end_column-1] == '"audit"'


@pytest.mark.parametrize("separator", [";", "\n", "\r\n", ";\n\n"])
def test_adjacent_rules_keep_last_identifier_and_comment_ownership(separator):
    source = f'table inet last {{ chain last {{ last used never accept comment ""{separator}drop; }}; }}'
    first, second = parse_modular(source).rules
    assert (first.table, first.chain) == ("last", "last")
    assert [s.kind for s in first.statements] == ["last_stmt", "verdict_stmt"]
    assert first.comment == "" and first.comment_span is not None
    assert second.comment is None and second.comment_span is None
    assert second.num_stmts == 1 and second.tokens == ["drop"]


@pytest.mark.parametrize("spelling,value", [
    ("audit", "audit"), ("audit.v1*", "audit.v1*"), ('"last"', "last"),
    ('"a  b; # literal"', "a  b; # literal"), ("192.0.2.1", "192.0.2.1"),
    ('"a' + "b" * 127 + '"', "a" + "b" * 127), ('"' + "é" * 64 + '"', "é" * 64),
])
def test_comment_values_and_exact_byte_limit(spelling, value):
    rule, = parse_modular(f"rule t c accept comment {spelling}").rules
    assert rule.comment == value
    assert rule.tokens[-1] == spelling


@pytest.mark.parametrize("template", [
    "add rule ip t c accept comment {}",
    "table inet t {{ comment {}; }}",
    "chain inet t c {{ comment {}; }}",
    "table inet t {{ set s {{ type ipv4_addr; comment {}; }}; }}",
    'add secmark inet t sm {{ "label"; comment {}; }}',
    "rule inet t c jump {{ drop comment {}; }}",
])
@pytest.mark.parametrize("payload", ["x" * 129, "é" * 64 + "x"])
def test_comment_overflow_reports_the_value_in_every_context(template, payload):
    literal = f'"{payload}"'
    source = "\n" + template.format(literal)
    with pytest.raises(SemanticError, match="comment too long") as error:
        parse_modular(source, "long.nft")
    span = error.value.span
    assert (span.source_name, span.line) == ("long.nft", 2)
    assert source.splitlines()[1][span.column-1:span.end_column-1] == literal


def test_nested_rules_are_local_to_their_own_statement():
    source = '''rule ip t c counter jump {
        drop comment "inner";
        goto { accept comment "leaf"; };
    } comment "outer"'''
    outer, = parse_modular(source).rules
    assert outer.num_stmts == 2 and outer.comment == "outer"
    first, second = outer.statements[1].rules
    assert first.comment == "inner" and first.num_stmts == 1
    assert second.comment is None and second.num_stmts == 1
    leaf, = second.statements[0].rules
    assert (leaf.chain, leaf.family, leaf.table, leaf.comment) == (None, "ip", "t", "leaf")
    assert leaf.span.line == 3


def test_commands_and_blocks_in_source_order_without_phantom_rules():
    result = parse_modular('''add rule t last position 2 counter name hits accept
insert rule ip6 t c index 0 drop
replace rule inet t c handle 4 return
delete rule inet t c handle 5
create chain ip t other { accept; }
table inet x { chain first { counter; }; chain second { drop; }; }
''')
    assert [(r.command, r.family, r.table, r.chain) for r in result.rules] == [
        ("add", "ip", "t", "last"), ("insert", "ip6", "t", "c"),
        ("replace", "inet", "t", "c"), ("create", "ip", "t", "other"),
        ("add", "inet", "x", "first"), ("add", "inet", "x", "second"),
    ]
    assert result.rules[0].statements[0].kind == "objref_stmt_counter"


def test_rule_tokens_round_trip_through_native_emitter():
    rules = parse_modular('chain ip t c { counter accept comment "ok"; drop; }').rules
    table = Table("ip", "t", chains=[Chain("c", rules=list(rules))])
    reparsed = parse_modular(emit(Document(tables=[table]))).rules
    assert [(r.tokens, r.comment, r.num_stmts) for r in reparsed] == [
        (r.tokens, r.comment, r.num_stmts) for r in rules
    ]


@pytest.mark.parametrize("source", [
    'rule ip t c comment "no statement"', 'rule ip t c accept comment "a" comment "b"',
    'rule ip t c accept comment "early" counter', 'add table ip "quoted"',
])
def test_invalid_base_forms(source):
    with pytest.raises(UnexpectedInput):
        parse_modular(source)


def test_meter_statement_does_not_inflate_parent_count():
    rule, = parse_modular("rule ip t c meter traffic { ip saddr counter } accept").rules
    meter, verdict = rule.statements
    assert rule.num_stmts == 2 and verdict.kind == "verdict_stmt"
    assert meter.kind == "meter_stmt"
    assert meter.inner.kind == "counter_stmt" and meter.inner.tokens == ("counter",)


def test_meter_preserves_anonymous_chain_without_promoting_it():
    rule, = parse_modular('rule ip t c meter traffic { ip saddr jump { drop comment "child"; } }').rules
    assert rule.num_stmts == 1
    child, = rule.statements[0].inner.rules
    assert child.chain is None and child.comment == "child"
