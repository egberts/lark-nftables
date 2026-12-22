"""Batch 16-01 on the numbered grammar and modular semantic path."""
import pytest

from nftables_lark import SemanticError, parse_modular


@pytest.mark.parametrize("flags, message", [
    ("mark . iif", "need either saddr or daddr"),
    ("saddr . daddr", "saddr and daddr are mutually exclusive"),
    ("daddr . iif . oif", "iif and oif are mutually exclusive"),
])
def test_fib_tuple_errors_point_to_tuple(flags, message):
    source = f"rule ip t c fib {flags} type local"
    with pytest.raises(SemanticError, match=message) as caught:
        parse_modular(source, "fib.nft")
    span = caught.value.span
    assert span.source_name == "fib.nft"
    assert source[span.column - 1:span.end_column - 1] == flags


def test_typeof_map_keeps_order_and_interval():
    decl, = parse_modular(
        "map inet t m { typeof iifname . ct original ip saddr : interval ip6 daddr . udp dport; }"
    ).declarations
    clause = decl.value
    assert clause.origin == "typeof" and clause.value_interval
    assert [a.datatype for a in clause.key] == ["ifname", "ipv4_addr"]
    assert [a.datatype for a in clause.value] == ["ipv6_addr", "inet_service"]
    assert clause.key[1].spelling == "ct original ip saddr"
    assert clause.key[1].span.column < clause.value[0].span.column


@pytest.mark.parametrize("fields,key,flags,result,datatype", [
    ("saddr", "oif", 1, 1, "iface_index"),
    ("daddr . mark . iif", "oifname", 14, 2, "ifname"),
    ("saddr . oif", "type", 17, 3, "fib_addrtype"),
    ("daddr . mark . mark", "check", 38, 1, "boolean"),
])
def test_fib_lookup_and_statement_owner(fields, key, flags, result, datatype):
    parsed = parse_modular(f"rule ip t c fib {fields} {key} 1")
    fib, number = parsed.expressions
    assert (fib.flags, fib.result, fib.datatype) == (flags, result, datatype)
    assert parsed.rules[0].statements[0].expressions == (fib, number)
    assert fib.span.column == 13


@pytest.mark.parametrize("ttl,mode", [("", 0), ("ttl loose ", 1), ("ttl skip ", 2)])
@pytest.mark.parametrize("field,flags", [("name", 0), ("version", 1)])
def test_osf_flags_and_ttl(ttl, mode, field, flags):
    parsed = parse_modular(f'rule t c osf {ttl}{field} "Linux"')
    osf, rhs = parsed.expressions
    assert (osf.ttl, osf.flags, osf.datatype, rhs.value) == (mode, flags, "string", "Linux")


@pytest.mark.parametrize("key,datatype", [
    ("ip saddr", "ipv4_addr"), ("meta mark", "mark"), ("ct saddr", "ipv4_addr"),
    ("fib daddr . iif type", "fib_addrtype"), ("osf ttl skip version", "string"),
    ("rt ip6 nexthop", "ipv6_addr"), ("numgen inc mod 4", "integer"),
    ("socket mark", "mark"), ("@nh,0,8", "integer"),
])
def test_inferred_set_key_uses_family_and_preserves_selector(key, datatype):
    decl, = parse_modular(f"set ip t s {{ typeof {key}; }}").declarations
    atom, = decl.value.key
    assert atom.datatype == datatype
    assert atom.selector.tokens == tuple(key.replace(",", " , ").replace("@", "@ ").split())
    assert decl.value.value is None and not decl.value.value_interval


def test_typeof_vs_explicit_type_and_map_value_concat():
    result = parse_modular('''table t {
        set s { type ipv4_addr; };
        map m { typeof ip saddr : ip daddr . udp dport . meta mark; };
    }''')
    explicit, inferred = [d.value for d in result.declarations]
    assert explicit.origin == "type" and explicit.key[0].selector is None
    assert [a.datatype for a in inferred.value] == ["ipv4_addr", "inet_service", "mark"]
    assert not inferred.value_interval


def test_queue_and_nonconstant_verdict():
    result = parse_modular('''map t q { typeof tcp dport : queue; }
map t v { typeof tcp dport : verdict; }''')
    queue, verdict = [d.value.value[0] for d in result.declarations]
    assert (queue.datatype, queue.bits, queue.byteorder) == ("queue", 16, "host")
    assert verdict.datatype == "verdict"
    assert verdict.verdict.code == 1 and not verdict.verdict.constant
    ports = [expr for expr in result.expressions if expr.key == "TCPHDR_DPORT"]
    assert len(ports) == 2


@pytest.mark.parametrize("source,phrase,word", [
    ("map t m { typeof meta mark : bogus; }", "map data type", "bogus"),
    ("map t m { typeof meta mark : tunnel id; }", "map data type", "tunnel"),
    ("set t s { typeof ip saddr . tunnel path; }", "primary expression type", "tunnel"),
])
def test_unserializable_types(source, phrase, word):
    with pytest.raises(SemanticError, match=f"{phrase} '{word}' lacks typeof serialization") as caught:
        parse_modular(source)
    assert caught.value.span.column == source.index(word) + 1


def test_hash_input_does_not_become_an_extra_concat_member():
    decl, = parse_modular("map t m { typeof jhash ip saddr mod 4 : ip daddr; }").declarations
    key, = decl.value.key
    assert key.selector.syntax == "hash_expr"
    assert decl.value.value[0].datatype == "ipv4_addr"


def test_set_block_expr_forwards_tree_or_bound_variable():
    result = parse_modular('''define ports = { 80, 443 }
set t s { type inet_service; elements = $ports; }
add element t s { 8080 }''')
    ref, literal = result.set_blocks
    assert ref is result.variables[0]
    assert literal.data == "set_expr"
    assert result.expressions[-1].value == "8080"


def test_serializable_selector_with_deferred_type_is_preserved():
    decl, = parse_modular("set inet t s { typeof ct original saddr; }").declarations
    atom, = decl.value.key
    assert atom.selector.syntax == "ct_expr"
    assert atom.datatype is None and atom.bits is None


def test_fib_validation_also_applies_to_collection_keys():
    with pytest.raises(SemanticError, match="need either saddr or daddr"):
        parse_modular("set t s { typeof fib mark type; }")


def test_nested_selectors_round_trip_without_changing_statement_ownership():
    from nftables_lark import emit
    from nftables_lark.ast import Chain, Document, Table
    from nftables_lark.modular import FibExpression, OsfExpression

    text = 'rule ip t c jump { fib daddr . iif check 1 osf ttl loose name "Linux" accept; }'
    rule, = parse_modular(text).rules
    table = Table("ip", "t", chains=[Chain("c", rules=[rule])])
    reparsed, = parse_modular(emit(Document(tables=[table]))).rules
    assert reparsed.tokens == rule.tokens
    outer, = reparsed.statements
    assert not outer.expressions
    fib, osf, _ = outer.rules[0].statements
    assert isinstance(fib.expressions[0], FibExpression)
    assert isinstance(osf.expressions[0], OsfExpression)


def test_tcp_option_selector_uses_shared_type_inference():
    decl, = parse_modular("set t s { typeof tcp option maxseg size; }").declarations
    assert decl.value.key[0].datatype == "integer"
