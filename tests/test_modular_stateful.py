"""Batch 30-01 stateful statements and shared time/byte units."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import (
    ConnlimitStatement, CounterStatement, LastStatement, LimitStatement, QuotaStatement,
)


def stateful(body):
    text = f"rule inet t c {body} accept"
    result = parse_modular(text, "state.nft")
    stmt, verdict = result.rules[0].statements
    value, = result.stateful
    assert stmt.stateful is value and verdict.stateful is None
    assert value.span == stmt.span and value.span.source_name == "state.nft"
    assert text[value.span.column - 1:value.span.end_column - 1] == body
    return value


@pytest.mark.parametrize("args,packets,size", [
    ("", 0, 0), (" packets 0xff", 255, 0), (" bytes 18446744073709551615", 0, 2**64 - 1),
    (" bytes 1 packets 2 bytes 3 packets 4", 4, 3),
])
def test_counter_assignments(args, packets, size):
    value = stateful("counter" + args)
    assert isinstance(value, CounterStatement)
    assert (value.packets, value.bytes) == (packets, size)


@pytest.mark.parametrize("body,used,is_set", [
    ("last", 0, False), ("last used never", 0, False), ("last used 0ms", 0, True),
    ("last used 1d2h3m4s5ms", 93784005, True), ("last used 1m30ms", 60030, True),
    ("last used 99999999s", 99999999000, True),
])
def test_last_time(body, used, is_set):
    value = stateful(body)
    assert isinstance(value, LastStatement)
    assert (value.used, value.set) == (used, is_set)


@pytest.mark.parametrize("spec,message", [
    ("bogus", "wrong time format"), ("123456789ms", "value too large"),
    ("dd", "Day has been specified twice"), ("hh", "Hour has been specified twice"),
    ("mm", "Minute has been specified twice"), ("ss", "Second has been specified twice"),
])
def test_time_diagnostic(spec, message):
    text = "rule inet t c last used " + spec
    with pytest.raises(SemanticError, match=message) as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == spec


def test_shared_time_specs_in_set():
    text = "set inet t s { type inet_service; timeout 3m; gc-interval 4s; }"
    result = parse_modular(text)
    assert [t.milliseconds for t in result.time_specs] == [180000, 4000]
    assert [text[t.span.column - 1:t.span.end_column - 1] for t in result.time_specs] == ["3m", "4s"]
    with pytest.raises(SemanticError, match="wrong time format"):
        parse_modular(text.replace("3m", "invalid"))


@pytest.mark.parametrize("args,count,flags", [
    ("0", 0, 0), ("over 42", 42, 1), ("0x100000001", 1, 0),
])
def test_connection_limit(args, count, flags):
    value = stateful("ct count " + args)
    assert isinstance(value, ConnlimitStatement)
    assert (value.count, value.flags) == (count, flags)


@pytest.mark.parametrize("args,size,used,flags", [
    ("10 bytes", 10, 0, 0), ("until 2 kbytes used 1 bytes", 2048, 1, 0),
    ("over 3 mbytes used 4 kbytes", 3 << 20, 4096, 1),
    ("1 bytes used 2 mbytes", 1, 2 << 20, 0),
    ("0x40000000000001 kbytes used 0x10000000000001 mbytes", 1024, 1 << 20, 0),
])
def test_quota_units_and_unsigned_products(args, size, used, flags):
    value = stateful("quota " + args)
    assert isinstance(value, QuotaStatement)
    assert (value.bytes, value.used, value.flags) == (size, used, flags)


@pytest.mark.parametrize("args,flags,rate,burst", [
    ("5/second", 0, None, None), ("over 2/minute burst 3 packets", 1, None, None),
    ("until 2 kbytes/second", 0, 1024, None),
    ("over 2 mbytes/hour burst 3 bytes", 1, 1 << 20, 1),
    ("1 bytes/day burst 4 kbytes", 0, 1, 1024),
])
def test_limit_modes_and_byte_scales(args, flags, rate, burst):
    value = stateful("limit rate " + args)
    assert isinstance(value, LimitStatement)
    assert (value.flags, value.rate_byte_scale, value.burst_byte_scale) == (flags, rate, burst)


@pytest.mark.parametrize("body", [
    "counter packets {} bytes 1", "counter bytes {} bytes 0", "ct count over {}",
    "quota {} bytes", "quota 2 bytes used {} kbytes",
])
def test_stateful_numeric_overflow(body):
    text = "rule inet t c " + body.format(2**64)
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == str(2**64)


@pytest.mark.parametrize("body", [
    "last used 42", "counter packets", "ct count until 3", "quota 5",
    "quota used 2 bytes", "limit rate over until 2/second",
])
def test_invalid_stateful_syntax(body):
    with pytest.raises(UnexpectedInput):
        parse_modular("rule inet t c " + body)


def test_named_objects_and_references_are_distinct():
    result = parse_modular("table inet t { quota q { over 2 kbytes used 1 bytes; };"
                           " limit l { rate until 2 mbytes/day; };"
                           " chain c { quota name q limit name l accept; }; }")
    quota, limit = result.stateful
    assert (quota.bytes, quota.used, quota.flags) == (2048, 1, 1)
    assert (limit.flags, limit.rate_byte_scale) == (0, 1 << 20)
    assert all(stmt.stateful is None for stmt in result.rules[0].statements)


def test_meter_and_included_chain_round_trip(tmp_path):
    child = tmp_path / "state.nft"
    child.write_text("jump { meter traffic { ip saddr counter packets 4 } last used 2s accept; }")
    result = parse_modular('chain inet t c { include "state.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    counter, last = result.stateful
    assert counter.span.source_name == last.span.source_name == str(child)
    assert result.time_specs[0].span.source_name == str(child)
    outer, = result.rules[0].statements
    meter, elapsed, _ = outer.rules[0].statements
    assert outer.stateful is meter.stateful is None
    assert meter.inner.stateful is counter and elapsed.stateful is last
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    assert (again.stateful[0].packets, again.stateful[1].used) == (4, 2000)
