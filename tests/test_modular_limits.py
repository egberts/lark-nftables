"""Batch 30-02 rate, interval and burst semantics."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import LimitStatement


def limit(args):
    text = f"rule inet t c limit rate {args} accept"
    result = parse_modular(text, "limits.nft")
    value, = result.stateful
    stmt, verdict = result.rules[0].statements
    assert isinstance(value, LimitStatement)
    assert stmt.stateful is value and verdict.stateful is None
    assert value.span.source_name == "limits.nft"
    assert text[value.span.column - 1:value.span.end_column - 1] == "limit rate " + args
    return value


@pytest.mark.parametrize("unit,seconds", [
    ("second", 1), ("minute", 60), ("hour", 3600), ("day", 86400), ("week", 604800),
])
@pytest.mark.parametrize("suffix,kind,scale,burst", [
    ("", 0, 1, 5), (" kbytes", 1, 1024, 0),
])
def test_rate_intervals_and_default_bursts(unit, seconds, suffix, kind, scale, burst):
    value = limit(f"over 7{suffix}/{unit}")
    assert (value.rate, value.unit, value.burst, value.type, value.flags) == (
        7 * scale, seconds, burst, kind, 1)


@pytest.mark.parametrize("args,rate,burst,kind", [
    ("until 0/second burst 1 packets", 0, 1, 0),
    ("0xff / second burst 0x10 packets", 255, 16, 0),
    ("18446744073709551615/second burst 4294967296 packets", 2**64 - 1, 0, 0),
    ("1 bytes/second burst 0 bytes", 1, 0, 1),
    ("until 2 mbytes/second burst 3 kbytes", 2 << 20, 3 << 10, 1),
    ("2 kbytes / second burst 3 mbytes", 2048, 3 << 20, 1),
    ("0x40000000000001 kbytes/second burst 4097 mbytes", 1024, 1 << 20, 1),
])
def test_explicit_bursts_and_native_widths(args, rate, burst, kind):
    value = limit(args)
    assert (value.rate, value.unit, value.burst, value.type, value.flags) == (
        rate, 1, burst, kind, 0)


def test_zero_packet_burst_points_to_entire_clause():
    text = "rule inet t c limit rate 2/minute burst 0 packets accept"
    with pytest.raises(SemanticError, match="packet limit burst must be > 0") as error:
        parse_modular(text, "zero.nft")
    span = error.value.span
    assert span.source_name == "zero.nft"
    assert text[span.column - 1:span.end_column - 1] == "burst 0 packets"


def test_named_limit_config_does_not_apply_inline_zero_burst_check():
    result = parse_modular("table inet t { limit p { rate 3/week burst 0 packets; };"
                           " limit b { rate over 4 mbytes/minute burst 2 kbytes; }; }")
    packets, byte_rate = result.stateful
    assert (packets.type, packets.rate, packets.unit, packets.burst) == (0, 3, 604800, 0)
    assert (byte_rate.type, byte_rate.flags, byte_rate.rate, byte_rate.unit, byte_rate.burst) == (
        1, 1, 4 << 20, 60, 2048)


@pytest.mark.parametrize("args", [
    "{}/day", "{} bytes/hour", "1/week burst {} packets", "1 bytes/second burst {} kbytes",
])
def test_limit_numeric_overflow(args):
    text = "rule inet t c limit rate " + args.format(2**64)
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == str(2**64)


@pytest.mark.parametrize("args", [
    "3/second burst 4 bytes", "2 bytes/hour burst 1 packets", "4/month", "1 kbytes/day burst 2",
])
def test_invalid_rate_neighbors(args):
    with pytest.raises(UnexpectedInput):
        limit(args)


def test_included_meter_limit_round_trip(tmp_path):
    child = tmp_path / "meter.nft"
    child.write_text("jump { meter traffic { ip saddr limit rate over 2 kbytes/minute"
                     " burst 8 bytes } accept; }")
    result = parse_modular('chain inet t c { include "meter.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    value, = result.stateful
    assert value.span.source_name == str(child)
    outer, = result.rules[0].statements
    assert outer.rules[0].statements[0].inner.stateful is value
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again, = parse_modular(emit(Document(tables=[table]))).stateful
    assert (again.type, again.rate, again.unit, again.burst, again.flags) == (1, 2048, 60, 8, 1)
