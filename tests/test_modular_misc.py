"""Batch 70-01 simple statement allocations and argument forwarding."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, parse_modular
from nftables_lark.modular import MapExpression, RangeExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "misc.nft").rules[0].statements[0]


@pytest.mark.parametrize("body", ['xt match "a"', "xt target foo"])
def test_xt_compat_diagnostic(body):
    with pytest.raises(SemanticError, match="unsupported xtables compat expression, use iptables-nft") as exc:
        statement(body)
    span = exc.value.span
    assert span.source_name == "misc.nft"
    assert span.end_column - span.column == len(body)


@pytest.mark.parametrize("options,mss,wscale,flags", [
    ("", 0, 0, 0), (" mss 65537", 1, 0, 1), (" wscale 0", 0, 0, 2),
    (" sack-perm", 0, 0, 4), (" timestamp timestamp", 0, 0, 8),
    (" mss 1460 wscale 14 timestamp sack-perm", 1460, 14, 15),
    (" wscale 2 mss 100 wscale 3 mss 200", 200, 3, 3),
])
def test_synproxy_options(options, mss, wscale, flags):
    stmt = statement("synproxy" + options)
    value = stmt.synproxy
    assert (value.mss, value.wscale, value.flags) == (mss, wscale, flags)
    assert value.span.end_column - value.span.column == len("synproxy")


@pytest.mark.parametrize("source", [
    "rule inet t c synproxy wscale 15 wscale 0",
    "synproxy inet t sp { mss 1460 wscale 15 timestamp; }",
])
def test_shared_wscale_limit(source):
    with pytest.raises(SemanticError, match="wscale must be in range 0-14") as exc:
        parse_modular(source)
    span = exc.value.span
    assert source[span.column - 1:span.end_column - 1] == "15"


def test_mss_validates_before_narrowing():
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        statement("synproxy mss 18446744073709551616")


@pytest.mark.parametrize("suffix", ["", ' device "eth0"'])
def test_dup(suffix):
    stmt = statement("dup to 192.0.2.1" + suffix)
    assert stmt.dup.to is stmt.statement_values[0]
    assert stmt.dup.dev is (stmt.statement_values[1] if suffix else None)
    assert stmt.dup.span == stmt.span


@pytest.mark.parametrize("args,family", [
    ('to "eth0"', 0), ('ip to 192.0.2.1 device "eth0"', 2),
    ('ip6 to 2001:db8::1 device "eth0"', 10),
])
def test_forward(args, family):
    stmt = statement("fwd " + args)
    assert stmt.fwd.family == family
    assert stmt.fwd.addr is (stmt.statement_values[0] if family else None)
    assert stmt.fwd.dev is stmt.statement_values[-1]
    assert stmt.fwd.span == stmt.span


@pytest.mark.parametrize("body,flags,number", [
    ("queue", 0, None), ("queue bypass", 1, None), ("queue fanout", 2, None),
    ("queue num 3 bypass,fanout", 3, "3"), ("queue bypass num 4 fanout num 6", 3, "6"),
    ("queue to 7", 0, "7"), ("queue flags bypass,fanout to 8", 3, "8"),
    ("queue flags fanout,fanout num 9", 2, "9"),
])
def test_queue_forms(body, flags, number):
    stmt = statement(body)
    queue = stmt.queue
    assert queue.flags == flags
    assert (queue.queue and queue.queue.value) == number
    if body.startswith(("queue to", "queue flags")):
        assert queue.span == stmt.span
        assert queue.queue is stmt.expressions[-1]
    else:
        assert queue.span.end_column - queue.span.column == len("queue")
        if number:
            assert queue.queue.span.column == stmt.span.column + body.rindex("num")


@pytest.mark.parametrize("spec", ["num", "to", "flags bypass num"])
def test_bound_queue_range(spec):
    result = parse_modular(f"define low = 3\nrule inet t c queue {spec} $low - 7")
    stmt = result.rules[0].statements[0]
    target = stmt.queue.queue
    assert isinstance(target, RangeExpression)
    assert target.left.value is stmt.operands[0].value
    assert target.right.value == "7"
    assert target.span.column == stmt.expressions[0].span.column - (4 if spec == "num" else 0)


def test_queue_computed_targets():
    stmt = statement("queue flags bypass to numgen inc mod 4")
    assert stmt.queue.queue is stmt.expressions[0]
    assert stmt.queue.queue.modulus == 4
    assert isinstance(statement("queue to tcp dport map { 80 : 1 }").queue.queue, MapExpression)


def test_included_queue_hash_and_statement_ownership(tmp_path):
    child = tmp_path / "actions.nft"
    child.write_text("jump { synproxy wscale 4 queue to jhash ip saddr mod 4; }")
    result = parse_modular('chain inet t c { include "actions.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assert outer.queue is outer.synproxy is None
    first, second = outer.rules[0].statements
    assert first.synproxy.span.source_name == second.queue.span.source_name == str(child)
    assert second.queue.queue is result.hashes[0]


@pytest.mark.parametrize("body", ["queue flags bypass", "dup to", "fwd ip to 192.0.2.1", "synproxy mss"])
def test_incomplete_statements(body):
    with pytest.raises(UnexpectedInput):
        statement(body)


@pytest.mark.parametrize("args,location", [
    ("num 5 bypass num $lo - $hi fanout", "num $lo - $hi"),
    ("flags bypass,fanout num $lo - $hi", "$lo - $hi"),
    ("flags fanout,bypass to $lo - $hi", "$lo - $hi"),
])
def test_queue_range_bindings_and_location(args, location):
    line = "rule inet t c queue " + args
    result = parse_modular("define lo = 3\ndefine hi = 7\n" + line)
    stmt = result.rules[0].statements[0]
    queue = stmt.queue
    assert queue.flags == 3
    target = queue.queue
    assert isinstance(target, RangeExpression)
    assert target.left is stmt.expressions[-2]
    assert target.right is stmt.expressions[-1]
    assert target.left.value is stmt.operands[-2].value
    assert target.right.value is stmt.operands[-1].value
    assert line[target.span.column - 1:target.span.end_column - 1] == location
    assert line[target.left.span.column - 1:target.left.span.end_column - 1] == "$lo"


@pytest.mark.parametrize("body", ["queue num 1 -", "queue flags bypass, to 1", "queue to 1 - 2 - 3"])
def test_invalid_queue_arguments(body):
    with pytest.raises(UnexpectedInput):
        statement(body)
