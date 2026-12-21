"""Batch 16-03 packet metadata, sockets, tunnels and number generators."""
import pytest
from lark import UnexpectedInput

from nftables_lark import SemanticError, emit, parse_modular
from nftables_lark.ast import Chain, Document, Table


@pytest.mark.parametrize("word,key,datatype,bits", [
    ("mark", "MARK", "mark", 32),
    ("iif", "IIF", "iface_index", 32),
    ("iifname", "IIFNAME", "ifname", 128),
    ("iiftype", "IIFTYPE", "iface_type", 16),
    ("oif", "OIF", "iface_index", 32),
    ("oifname", "OIFNAME", "ifname", 128),
    ("oiftype", "OIFTYPE", "iface_type", 16),
    ("skuid", "SKUID", "uid", 32),
    ("skgid", "SKGID", "gid", 32),
    ("nftrace", "NFTRACE", "integer", 1),
    ("rtclassid", "RTCLASSID", "realm", 32),
    ("ibrname", "BRI_IIFNAME", "ifname", 128),
    ("obrname", "BRI_OIFNAME", "ifname", 128),
    ("pkttype", "PKTTYPE", "pkt_type", 8),
    ("cpu", "CPU", "integer", 32),
    ("iifgroup", "IIFGROUP", "devgroup", 32),
    ("oifgroup", "OIFGROUP", "devgroup", 32),
    ("cgroup", "CGROUP", "integer", 32),
    ("ipsec", "SECPATH", "boolean", 8),
    ("time", "TIME_NS", "time", 64),
    ("day", "TIME_DAY", "day", 8),
    ("hour", "TIME_HOUR", "hour", 32),
])
def test_unqualified_meta_keys(word, key, datatype, bits):
    for prefix in ("", "meta "):
        expr, _ = parse_modular(f"rule t c {prefix}{word} 1").expressions
        assert expr.key == "NFT_META_" + key
        assert (expr.datatype, expr.bits, expr.byteorder) == (datatype, bits, "host")
        assert expr.qualified == bool(prefix)


@pytest.mark.parametrize("field,key,datatype,level", [
    ("transparent", "TRANSPARENT", "boolean", 0),
    ("mark", "MARK", "mark", 0),
    ("wildcard", "WILDCARD", "boolean", 0),
    ("cgroupv2 level 0x10", "CGROUPV2", "cgroupv2", 16),
])
def test_socket_key_and_level(field, key, datatype, level):
    source = f"rule inet t c socket {field} 1"
    result = parse_modular(source, "socket.nft")
    expr, rhs = result.expressions
    assert expr.key == "NFT_SOCKET_" + key
    assert (expr.datatype, expr.level) == (datatype, level)
    assert expr.span.source_name == "socket.nft"
    assert source[expr.span.column - 1:expr.span.end_column - 1] == "socket " + field
    assert result.rules[0].statements[0].expressions == (expr, rhs)


@pytest.mark.parametrize("word,datatype", [("path", "boolean"), ("id", "integer")])
def test_tunnel_keys(word, datatype):
    expr, _ = parse_modular(f"rule t c tunnel {word} 1").expressions
    assert (expr.key, expr.datatype) == ("NFT_TUNNEL_" + word.upper(), datatype)


@pytest.mark.parametrize("spec,mode,modulus,offset", [
    ("inc mod 4", "INCREMENTAL", 4, 0),
    ("random mod 010 offset 0xff", "RANDOM", 8, 255),
    ("inc mod 0x100000001 offset 4294967300", "INCREMENTAL", 1, 4),
])
def test_numgen_arguments(spec, mode, modulus, offset):
    expr, _ = parse_modular(f"rule t c numgen {spec} 1").expressions
    assert expr.mode == "NFT_NG_" + mode
    assert (expr.modulus, expr.offset, expr.datatype) == (modulus, offset, "integer")


@pytest.mark.parametrize("source", [
    'rule inet t c socket cgroupv2 level 2 "system.slice"',
    "rule inet t c meta mark set socket cgroupv2 level 2",
    "set inet t s { typeof socket cgroupv2 level 2; }",
    "describe socket cgroupv2 level 2",
])
def test_socket_level_in_original_request_contexts(source):
    parsed = parse_modular(source)
    expr = parsed.expressions[0]
    assert (expr.key, expr.level, expr.datatype) == ("NFT_SOCKET_CGROUPV2", 2, "cgroupv2")
    if parsed.declarations:
        atom, = parsed.declarations[0].value.key
        assert (atom.datatype, atom.bits) == ("cgroupv2", 64)


@pytest.mark.parametrize("source", [
    "socket cgroupv2 2", "socket cgroup level 2", "socket cgroupv2 level",
    "socket mark level 1", "tunnel bogus", "numgen inc 4", "numgen inc mod 4 offset",
])
def test_invalid_selector_syntax(source):
    with pytest.raises(UnexpectedInput):
        parse_modular("describe " + source)


@pytest.mark.parametrize("prefix", [
    "socket cgroupv2 level", "numgen inc mod", "numgen random mod 17 offset",
])
def test_unsigned_limit_before_conversion(prefix):
    source = f"describe {prefix} 18446744073709551616"
    with pytest.raises(SemanticError, match="invalid unsigned integer") as error:
        parse_modular(source)
    assert error.value.span.column == source.index("184467") + 1


def test_anonymous_chain_ownership_and_emission():
    source = 'rule inet t c jump { socket mark 1 tunnel id 42 meta mark set numgen inc mod 8 offset 3; }'
    rule, = parse_modular(source).rules
    table = Table("inet", "t", chains=[Chain("c", rules=[rule])])
    result = parse_modular(emit(Document(tables=[table])))
    assert result.rules[0].tokens == rule.tokens
    outer, = result.rules[0].statements
    assert outer.expressions == ()
    socket, tunnel, assignment = outer.rules[0].statements
    assert socket.expressions[0].key == "NFT_SOCKET_MARK"
    assert tunnel.expressions[0].key == "NFT_TUNNEL_ID"
    assert assignment.meta_key == "NFT_META_MARK"
    assert assignment.expressions[0].offset == 3


@pytest.mark.parametrize("prefix,alias,canonical", [
    ("", "ibriport", "ibrname"), ("", "obriport", "obrname"), ("meta ", "secpath", "ipsec"),
])
def test_compatibility_names_preserve_spelling(prefix, alias, canonical):
    def selector(word):
        return parse_modular(f"rule t c {prefix}{word} 1").expressions[0]

    legacy, current = selector(alias), selector(canonical)
    assert legacy.spelling == alias
    assert (legacy.key, legacy.datatype, legacy.bits) == (current.key, current.datatype, current.bits)


@pytest.mark.parametrize("spec", ["jhash ip saddr mod 4", "symhash mod 4"])
def test_shared_offset_rejects_overflow_in_hash_expressions(spec):
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular(f"rule t c {spec} offset 18446744073709551616 1")


def test_socket_level_conversion_preserves_original_token():
    result = parse_modular("rule t c socket cgroupv2 level 0x100000001 1")
    assert result.expressions[0].level == 1
    assert "0x100000001" in result.rules[0].tokens
