"""Batch 50-06 hash, list, assignment and encapsulation actions."""
import pytest

from nftables_lark import SemanticError, parse_modular
from nftables_lark.modular import ConcatExpression, ListExpression


def statement(body):
    return parse_modular("rule inet t c " + body, "writes.nft").rules[0].statements[0]


@pytest.mark.parametrize("spec,kind,modulus,seeded,seed,offset", [
    ("symhash mod 4", "NFT_HASH_SYM", 4, False, 0, 0),
    ("symhash mod 4294967297 offset 4294967298", "NFT_HASH_SYM", 1, False, 0, 2),
    ("jhash ip saddr mod 8", "NFT_HASH_JENKINS", 8, False, 0, 0),
    ("jhash ip saddr mod 8 seed 0", "NFT_HASH_JENKINS", 8, True, 0, 0),
    ("jhash ip saddr mod 8 seed 4294967299 offset 7", "NFT_HASH_JENKINS", 8, True, 3, 7),
])
def test_hash_arguments(spec, kind, modulus, seeded, seed, offset):
    result = parse_modular(f"rule inet t c {spec} == 1")
    value, = result.hashes
    assert result.rules[0].statements[0].match.left is value
    assert (value.type, value.modulus, value.seed_set, value.seed, value.offset) == (
        kind, modulus, seeded, seed, offset)
    assert value.span.end_column - value.span.column == len(spec)
    if kind == "NFT_HASH_SYM":
        assert value.expr is None
    else:
        assert value.expr is result.expressions[0]


@pytest.mark.parametrize("prefix", ["symhash mod", "jhash ip saddr mod", "jhash ip saddr mod 8 seed"])
def test_hash_overflow(prefix):
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        statement(prefix + " 18446744073709551616 == 0")
    assert error.value.span.end_column - error.value.span.column == 20


def test_hash_assignment_in_anonymous_chain():
    outer = statement("jump { ct mark set jhash ip saddr . tcp sport mod 7 seed 42; }")
    inner, = outer.rules[0].statements
    assert not outer.expressions
    assert inner.ct.value is inner.statement_values[0]
    assert isinstance(inner.ct.value.expr, ConcatExpression)
    assert inner.ct.value.expr.parts == inner.expressions


def test_statement_list_preserves_duplicates_and_locations():
    stmt = statement("ct label set red,blue,red")
    value = stmt.ct.value
    assert isinstance(value, ListExpression)
    assert value.items == stmt.expressions
    assert [item.value for item in value.items] == ["red", "blue", "red"]
    assert [s.column - value.span.column for s in value.comma_spans] == [3, 8]
    assert value.span.end_column == stmt.span.end_column


@pytest.mark.parametrize("key,direction", [("mark", -1), ("original zone", 0), ("reply zone", 1)])
def test_ct_write_direction(key, direction):
    stmt = statement(f"ct {key} set 7")
    assert (stmt.ct.kind, stmt.ct.direction, stmt.ct.object_type) == ("ct", direction, None)
    assert stmt.ct.key == stmt.ct_key
    assert stmt.ct.value is stmt.statement_values[0]


def test_helper_is_object_reference():
    stmt = statement('ct helper set "ftp"')
    assert (stmt.ct.kind, stmt.ct.object_type) == ("objref", "NFT_OBJECT_CT_HELPER")
    assert stmt.ct.value.value == "ftp"


@pytest.mark.parametrize("target,kind", [
    ("@nh,8,8", "payload"), ("ip ttl", "payload"), ("tcp option maxseg size", "exthdr"),
    ("ip option ra value", "exthdr"), ("vxlan tcp option maxseg size", "exthdr"),
])
def test_payload_assignment_dispatch(target, kind):
    stmt = statement(target + " set 1")
    assert stmt.payload.kind == kind
    assert stmt.payload.span == stmt.span
    assert stmt.payload.value is stmt.statement_values[0]
    assert stmt.payload.target.span.column == stmt.span.column


@pytest.mark.parametrize("spec,key,offset,bits,datatype", [
    ("vxlan vni", "VXLANHDR_VNI", 32, 24, "integer"),
    ("vxlan flags", "VXLANHDR_FLAGS", 0, 8, "bitmask"),
    ("geneve vni", "GNVHDR_VNI", 32, 24, "integer"),
    ("geneve type", "GNVHDR_TYPE", 16, 16, "ether_type"),
    ("gre flags", "GREHDR_FLAGS", 0, 5, "integer"),
    ("gre version", "GREHDR_VERSION", 13, 3, "integer"),
    ("gre protocol", "GREHDR_PROTOCOL", 16, 16, "ether_type"),
])
def test_tunnel_field(spec, key, offset, bits, datatype):
    stmt = statement(spec + " 1")
    header = stmt.match.left
    assert header is stmt.expressions[0]
    assert (header.key, header.offset, header.bits, header.datatype) == (key, offset, bits, datatype)
    assert header.inner_desc == (None if spec.startswith("gre ") else header.protocol)


@pytest.mark.parametrize("tunnel", ["vxlan", "geneve", "gre"])
def test_inner_locations(tunnel):
    stmt = statement(tunnel + " ip saddr 192.0.2.1")
    header = stmt.match.left
    assert header.inner_desc == "proto_" + tunnel
    assert header.protocol == "proto_ip"
    leaf = stmt.expressions[0]
    assert leaf.span.column == stmt.span.column + len(tunnel) + 1
    assert header.span.column == (leaf.span.column if tunnel == "gre" else stmt.span.column)
