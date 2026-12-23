"""Batch 80-02 dynamic set and map statements, meters and element options."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import ConcatExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "dynamic.nft").rules[0].statements[0]


@pytest.mark.parametrize("word,op", [("add", 0), ("update", 1), ("delete", 2)])
@pytest.mark.parametrize("template", ["set {} ip saddr @seen", "{} @seen {{ ip saddr }}"])
def test_set_syntax_and_operation(word, op, template):
    stmt = statement(template.format(word))
    value = stmt.dynamic
    assert value.op == op and value.span == stmt.span
    assert (value.set.kind, value.set.value) == ("set", "seen")
    assert value.key.key.key == "IPHDR_SADDR"
    assert value.data is None and value.stateful == ()
    assert value.key.options is None and value.key.span == value.key.key_span
    assert stmt.meter is None


def test_bound_set_and_ordered_actions():
    result = parse_modular('define target_set = @seen\nrule inet t c update $target_set { ip saddr . tcp dport'
                           ' timeout 1s expires 4ms timeout 2s comment "key" counter last used 3s }')
    stmt = result.rules[0].statements[0]
    value = stmt.dynamic
    assert value.set.value is result.variables[0]
    assert value.stateful is stmt.stateful_list
    assert value.stateful == result.stateful
    key = value.key
    assert key.stateful == ()
    assert isinstance(key.key, ConcatExpression)
    assert (key.timeout, key.expiration, key.comment) == (2000, 4, "key")
    assert key.span == key.key_span == key.key.span
    assert key.options.data == "set_elem_options"


@pytest.mark.parametrize("actions", ["", " counter packets 3 last used 1s"])
def test_map_key_and_data_have_separate_options(actions):
    stmt = statement('add @hits { ip saddr timeout 1s comment "key"' + actions +
                     ' : tcp dport expires 2m comment "data" }')
    value = stmt.dynamic
    assert value.op == 0 and value.set.value == "hits"
    assert (value.key.timeout, value.key.expiration, value.key.comment) == (1000, 0, "key")
    assert (value.data.timeout, value.data.expiration, value.data.comment) == (0, 120000, "data")
    assert value.key.key is stmt.expressions[1]
    assert value.data.key is stmt.expressions[2]
    assert value.data.span == value.data.key_span
    assert value.stateful is stmt.stateful_list
    assert len(value.stateful) == (2 if actions else 0)


@pytest.mark.parametrize("size,expected", [
    ("", 0), (" size 1024", 1024), (" size 0x100000001", 1),
    (" size 18446744073709551615", 4294967295),
])
def test_meter_size_and_location(size, expected):
    key = 'ip saddr timeout 5s comment "host"'
    line = f"rule inet t c meter hosts{size} {{ {key} counter }}"
    stmt = parse_modular(line).rules[0].statements[0]
    meter = stmt.meter
    assert (meter.name, meter.size, meter.span) == ("hosts", expected, stmt.span)
    assert meter.stmt is stmt.inner
    assert meter.stmt.stateful.packets == 0
    assert meter.key.timeout == 5000
    span = meter.key.span
    assert line[span.column - 1:span.end_column - 1] == key
    assert meter.key.key_span == meter.key.key.span


def test_meter_size_overflow():
    with pytest.raises(SemanticError, match="invalid unsigned integer") as exc:
        statement("meter hosts size 18446744073709551616 { ip saddr counter }")
    assert exc.value.span.end_column - exc.value.span.column == 20


@pytest.mark.parametrize("body", [
    'update @seen { ip saddr comment "" comment "again" }',
    'add @hits { ip saddr : tcp dport comment "a" expires 1s comment "again" }',
    'meter hits { ip saddr comment "a" comment "again" counter }',
])
def test_duplicate_comment_location(body):
    with pytest.raises(SemanticError, match="statement is duplicated") as exc:
        statement(body)
    span = exc.value.span
    assert span.source_name == "dynamic.nft"
    assert ("rule inet t c " + body)[span.column - 1:span.end_column - 1] == 'comment "again"'


def test_comment_byte_limit():
    text = "é" * 64
    assert statement(f'add @s {{ ip saddr comment "{text}" }}').dynamic.key.comment == text
    with pytest.raises(SemanticError, match="comment too long"):
        statement(f'meter m {{ ip saddr comment "{text}x" counter }}')


@pytest.mark.parametrize("body", [
    "add @seen { ip saddr timeout never }", "update @hits { ip saddr : tcp dport expires never }",
    "meter hosts { ip saddr timeout never counter }",
])
def test_dynamic_times_use_regular_time_spec(body):
    with pytest.raises(SemanticError, match="wrong time format"):
        statement(body)


def test_meter_nested_update_round_trip(tmp_path):
    child = tmp_path / "updates.nft"
    child.write_text("meter hosts size 42 { ip saddr update @seen { tcp dport timeout 1s counter } }")
    result = parse_modular('chain inet t c { include "updates.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    stmt = result.rules[0].statements[0]
    assert stmt.meter.key.span.source_name == stmt.inner.dynamic.span.source_name == str(child)
    assert stmt.stateful_list == () and stmt.inner.dynamic.stateful == result.stateful
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    meter = again.rules[0].statements[0].meter
    assert (meter.size, meter.stmt.dynamic.key.timeout) == (42, 1000)


@pytest.mark.parametrize("body", ["meter m { ip saddr }", "add @s { ip saddr : }", "set add ip saddr"])
def test_incomplete_statements(body):
    with pytest.raises(UnexpectedInput):
        statement(body)
