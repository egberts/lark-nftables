"""Batch 16-04 IPsec, route and connection-tracking expression actions."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("spec,key,direction,index,protocol,datatype", [
    ("in spi", "SPI", 0, 0, None, "integer"),
    ("out spnum 0xff reqid", "REQID", 1, 255, None, "integer"),
    ("in spnum 010 ip saddr", "SADDR_IP4", 0, 8, "NFPROTO_IPV4", "ipv4_addr"),
    ("out ip daddr", "DADDR_IP4", 1, 0, "NFPROTO_IPV4", "ipv4_addr"),
    ("out spnum 255 ip6 saddr", "SADDR_IP6", 1, 255, "NFPROTO_IPV6", "ipv6_addr"),
    ("in ip6 daddr", "DADDR_IP6", 0, 0, "NFPROTO_IPV6", "ipv6_addr"),
])
def test_xfrm_keys(spec, key, direction, index, protocol, datatype):
    source = f"rule inet t c ipsec {spec} 1"
    result = parse_modular(source, "policies.nft")
    expr, rhs = result.expressions
    assert expr.key == "NFT_XFRM_KEY_" + key
    assert (expr.direction, expr.spnum, expr.protocol) == (direction, index, protocol)
    assert expr.datatype == datatype
    assert expr.span.source_name == "policies.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == "ipsec " + spec
    assert result.rules[0].statements[0].expressions == (expr, rhs)


@pytest.mark.parametrize("key", ["spi", "reqid", "ip saddr", "ip6 daddr"])
def test_xfrm_spnum_error_covers_the_whole_option(key):
    text = f"describe ipsec out spnum 256 {key}"
    with pytest.raises(SemanticError, match="value too large") as error:
        parse_modular(text)
    span = error.value.span
    assert text[span.column - 1:span.end_column - 1] == "spnum 256"


@pytest.mark.parametrize("spec,key,protocol,datatype", [
    ("classid", "CLASSID", None, "realm"),
    ("mtu", "TCPMSS", None, "integer"),
    ("ipsec", "XFRM", None, "boolean"),
    ("nexthop", "NEXTHOP4", None, None),
    ("ip nexthop", "NEXTHOP4", "NFPROTO_IPV4", "ipv4_addr"),
    ("ip6 nexthop", "NEXTHOP6", "NFPROTO_IPV6", "ipv6_addr"),
    ("ip6 mtu", "TCPMSS", "NFPROTO_IPV6", "integer"),
])
def test_route_protocol_and_implicit_flag(spec, key, protocol, datatype):
    expr, = parse_modular("describe rt " + spec).expressions
    assert (expr.key, expr.protocol) == ("NFT_RT_" + key, protocol)
    assert expr.implicit == (protocol is None)
    assert expr.datatype == datatype


@pytest.mark.parametrize("spec,key,direction,datatype", [
    ("state", "STATE", -1, "ct_state"),
    ("packets", "PKTS", -1, "integer"),
    ("original packets", "PKTS", 0, "integer"),
    ("reply proto-src", "PROTO_SRC", 1, "inet_service"),
    ("original saddr", "SRC", 0, None),
    ("original ip saddr", "SRC_IP", 0, "ipv4_addr"),
    ("reply ip daddr", "DST_IP", 1, "ipv4_addr"),
    ("reply ip6 saddr", "SRC_IP6", 1, "ipv6_addr"),
    ("original ip6 daddr", "DST_IP6", 0, "ipv6_addr"),
])
def test_ct_directions_and_keys(spec, key, direction, datatype):
    expr, = parse_modular("describe ct " + spec).expressions
    assert (expr.key, expr.direction, expr.datatype) == ("NFT_CT_" + key, direction, datatype)


@pytest.mark.parametrize("spec", [
    "ipsec in saddr", "ipsec out ip6 reqid", "ipsec in spnum -1 spi",
    "rt ip6 bogus", "rt secpath", "ct reply state", "ct original ip mark",
])
def test_invalid_selector_neighbors(spec):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + spec)


def test_xfrm_overflow_precedes_policy_index_check():
    text = "describe ipsec in spnum 18446744073709551616 spi"
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(text)
    assert error.value.span.column == text.index("184467") + 1


def test_typeof_state_and_route_terms():
    result = parse_modular(
        "map inet t m { typeof ipsec in reqid . ipsec out spi : ipsec in ip6 daddr . rt ip nexthop; }"
    )
    clause = result.declarations[0].value
    assert [(a.datatype, a.bits, a.byteorder) for a in clause.key] == [
        ("integer", 32, "host"), ("integer", 32, "big")]
    assert [(a.datatype, a.bits) for a in clause.value] == [("ipv6_addr", 128), ("ipv4_addr", 32)]
    assert [a.datatype for a in clause.key + clause.value] == [e.datatype for e in result.expressions]


def test_xfrm_invalid_index_in_included_typeof(tmp_path):
    included = tmp_path / "bad.nft"
    included.write_text("set t s { typeof ipsec out spnum 0x100 ip6 saddr; }")
    with pytest.raises(SemanticError, match="value too large") as error:
        parse_modular('include "bad.nft";', resolve_includes=True, include_paths=[tmp_path])
    assert error.value.span.source_name == str(included)


def test_anonymous_chain_selector_round_trip():
    result = parse_modular(
        "rule inet t c jump { ipsec in spnum 2 spi 10 rt mtu 1400 ct reply packets 4 accept; }"
    )
    table = Table("inet", "t", chains=[Chain("c", rules=list(result.rules))])
    reparsed = parse_modular(emit(Document(tables=[table])))
    assert reparsed.rules[0].tokens == result.rules[0].tokens
    outer, = reparsed.rules[0].statements
    assert outer.expressions == ()
    xfrm, route, ct, _ = outer.rules[0].statements
    assert xfrm.expressions[0].spnum == 2
    assert route.expressions[0].key == "NFT_RT_TCPMSS"
    assert ct.expressions[0].direction == 1


def test_ipsec_and_reply_depend_on_context():
    result = parse_modular("rule t c ipsec 1 rt ipsec 1 ct direction reply")
    meta, _, route, _, ct, symbol = result.expressions
    assert (meta.key, route.key, ct.key) == ("NFT_META_SECPATH", "NFT_RT_XFRM", "NFT_CT_DIRECTION")
    assert (symbol.kind, symbol.value) == ("symbol", "reply")


def test_assignment_rhs_keeps_selector_order():
    result = parse_modular("rule t c meta mark set ct mark | rt classid")
    statement, = result.rules[0].statements
    assert statement.meta_key == "NFT_META_MARK"
    assert [expr.key for expr in statement.expressions] == ["NFT_CT_MARK", "NFT_RT_CLASSID"]
