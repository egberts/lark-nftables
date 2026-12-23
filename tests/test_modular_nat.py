"""Batch 60-01 NAT and transparent proxy statement actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import emit, parse_modular
from nftables_lark.ast import Chain, Document, Table
from nftables_lark.modular import MapExpression, PrefixExpression, RangeExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "nat.nft").rules[0].statements[0]


@pytest.mark.parametrize("body,family,addr,port", [
    ("snat 192.0.2.1", 0, "192.0.2.1", None),
    ("dnat to 192.0.2.1", 0, "192.0.2.1", None),
    ("snat ip6 to 2001:db8::1", 10, "2001:db8::1", None),
    ("dnat 192.0.2.1:80", 0, "192.0.2.1", "80"),
    ("snat to 192.0.2.1:80", 0, "192.0.2.1", "80"),
    ("dnat ip to 192.0.2.1:80", 2, "192.0.2.1", "80"),
    ("snat :443", 0, None, "443"),
    ("dnat to :443", 0, None, "443"),
    ("tproxy to 192.0.2.1", 0, "192.0.2.1", None),
    ("tproxy ip6 to 2001:db8::1", 10, "2001:db8::1", None),
    ("tproxy to :80", 0, None, "80"),
    ("tproxy to 192.0.2.1:80", 0, "192.0.2.1", "80"),
    ("tproxy ip to 192.0.2.1:80", 2, "192.0.2.1", "80"),
    ("tproxy ip6 to :80", 10, None, "80"),
])
def test_translation_targets(body, family, addr, port):
    stmt = statement(body)
    if body.startswith("tproxy"):
        assert stmt.nat is None and stmt.tproxy.span == stmt.span
        target = stmt.tproxy
        service = target.port
    else:
        assert stmt.tproxy is None
        target = stmt.nat
        assert target.type == (0 if body.startswith("snat") else 1)
        assert target.span.end_column - target.span.column == 4
        service = target.proto
    assert target.family == family
    assert (target.addr and target.addr.value) == addr
    assert (service and service.value) == port
    if addr:
        assert target.addr is stmt.statement_values[0]
    if port:
        assert service is stmt.statement_values[-1]


@pytest.mark.parametrize("args,family,type_flags,flags", [
    ("ip addr . port to 192.0.2.1 . 80", 2, 4, 0),
    ("ip interval to 192.0.2.1", 2, 0, 0),
    ("interval to 192.0.2.1", 0, 0, 0),
    ("ip prefix to 192.0.2.0/24", 2, 2, 64),
    ("prefix to 192.0.2.0/24", 0, 2, 64),
    ("prefix to 192.0.2.0/24 persistent", 0, 2, 8),
    ("to 192.0.2.1 random,persistent,fully-random,random", 0, 0, 28),
    ("to 192.0.2.1 random,persistent fully-random", 0, 0, 16),
])
def test_nat_modifiers(args, family, type_flags, flags):
    stmt = statement("dnat " + args)
    nat = stmt.nat
    assert (nat.family, nat.type_flags, nat.flags) == (family, type_flags, flags)
    assert nat.addr is stmt.statement_values[0] and nat.proto is None
    if type_flags == 2:
        assert isinstance(nat.addr, PrefixExpression)


@pytest.mark.parametrize("body,port,flags", [
    ("masquerade", None, 0),
    ("masquerade to :80", "80", 0),
    ("masquerade to :80 random,persistent", "80", 12),
    ("masquerade fully-random", None, 16),
    ("redirect", None, 0),
    ("redirect to 80", "80", 0),
    ("redirect to :80", "80", 0),
    ("redirect persistent", None, 8),
    ("redirect to 80 random", "80", 4),
    ("redirect to :80 fully-random,persistent", "80", 24),
])
def test_port_translations(body, port, flags):
    stmt = statement(body)
    nat = stmt.nat
    assert nat.type == (2 if body.startswith("masquerade") else 3)
    assert (nat.addr, nat.family, nat.type_flags, nat.flags) == (None, 0, 0, flags)
    assert (nat.proto and nat.proto.value) == port
    assert nat.span.end_column - nat.span.column == len(body.split()[0])


def test_map_colon_does_not_select_port():
    stmt = statement("dnat to tcp dport map { 80 : 192.0.2.1 }")
    assert isinstance(stmt.nat.addr, MapExpression)
    assert stmt.nat.proto is None


def test_anonymous_chain_round_trip(tmp_path):
    child = tmp_path / "translate.nft"
    child.write_text("jump { dnat ip to 192.0.2.1:80-90 persistent; }")
    result = parse_modular('chain inet t c { include "translate.nft"; }',
                           resolve_includes=True, include_paths=[tmp_path])
    outer, = result.rules[0].statements
    assert outer.nat is None
    nat = outer.rules[0].statements[0].nat
    assert nat.span.source_name == str(child)
    assert isinstance(nat.proto, RangeExpression)
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    again = parse_modular(emit(Document(tables=[table])))
    nat = again.rules[0].statements[0].rules[0].statements[0].nat
    assert (nat.family, nat.addr.value, nat.proto.left.value, nat.proto.right.value, nat.flags) == (
        2, "192.0.2.1", "80", "90", 8)


@pytest.mark.parametrize("body", [
    "snat", "dnat ip to :80", "tproxy to :", "masquerade to 80", "redirect to", "snat :80 random,",
])
def test_invalid_neighbors(body):
    with pytest.raises(UnexpectedInput):
        statement(body)
