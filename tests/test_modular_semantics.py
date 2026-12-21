"""Batch 90-10 exercises the numbered grammar, independent of the legacy parser."""
import pytest

from nftables_lark import SemanticError, emit, parse, parse_modular
from nftables_lark.ast import Document, Table
from nftables_lark.modular import Variable


OBJECTS = [
    ("ct expectation", "dport 21;"),
    ("ct count", "over 3;"),
    ("limit", "rate 3/second;"),
    ("secmark", '"system_u:object_r:packet_t:s0";'),
    ("synproxy", "mss 1460 wscale 7 timestamp sack-perm;"),
]


@pytest.mark.parametrize("kind,config", OBJECTS)
def test_object_accumulator(kind, config):
    source = f'table inet t {{ {kind} obj {{ {config} comment "audit"; }}; {kind} other {{ }}; }}'
    first, second = parse_modular(source, "objects.nft").declarations
    assert (first.family, first.table, first.value.kind, first.value.name) == ("inet", "t", kind, "obj")
    assert first.value.span.source_name == "objects.nft"
    assert "".join(first.value.options[0]) == config[:-1].replace(" ", "")
    assert first.value.options[1] == ["comment", '"audit"']
    assert second.value.name == "other" and not second.value.options
    assert first.value.items[1].span.column == source.index("comment") + 1
    # Reuse the existing emitter on the actual modular AST nodes.
    table = Table(first.family, first.table, objects=[first.value, second.value])
    emitted = emit(Document(tables=[table]))
    assert parse(emitted).tables[0].objects[0].options == first.value.options
    again = parse_modular(emitted).declarations
    assert [d.value.options for d in again] == [first.value.options, []]


@pytest.mark.parametrize("kind,config", OBJECTS)
def test_duplicate_comment_points_at_second_clause(kind, config):
    text = f'add {kind} inet t obj {{ comment ""; {config}\n comment "second"; }}'
    with pytest.raises(SemanticError, match="comment already set") as error:
        parse_modular(text, "dup.nft")
    span = error.value.span
    assert (span.source_name, span.line, span.column) == ("dup.nft", 2, 2)


@pytest.mark.parametrize("kind,config", OBJECTS[-2:])
@pytest.mark.parametrize("verb", ["add", "create"])
def test_inline_and_braced_options_match(verb, kind, config):
    inline, = parse_modular(f"{verb} {kind} inet t obj {config}").declarations
    braced, = parse_modular(f"add {kind} inet t obj {{ {config} }}").declarations
    assert inline.value.options == braced.value.options
    assert inline.value.kind == kind


def test_block_order_and_separate_comment_owners():
    source = '''table t {
    secmark a { define n = 1; comment "first"; "label"; };
    secmark b { comment "other"; };
    }'''
    a, b = parse_modular(source).declarations
    assert a.family == "ip"
    assert [item.kind for item in a.value.items] == ["common_block", "comment_spec", "secmark_config"]
    assert a.value.options == [["comment", '"first"'], ['"label"']]
    assert b.value.options == [["comment", '"other"']]


@pytest.mark.parametrize("kind,priority,expected", [
    ("filter", "-10", -10), ("route", "0x10", 16), ("nat", "dstnat", "dstnat"),
    ("filter", "out", "out"), ("filter", "out + 0x10", "out + 16"),
    ("filter", "filter - 2", "filter - 2"),
])
def test_priority_and_spans(kind, priority, expected):
    text = f"add chain inet t c {{ type {kind} hook output priority {priority}; }}"
    entry, = parse_modular(text, "hook.nft").declarations
    hook = entry.value
    assert (hook.chain, hook.chain_type, hook.name) == ("c", kind, "output")
    assert hook.priority == expected and hook.devices is None
    for span, word in [(hook.type_span, kind), (hook.hook_span, "output"),
                       (hook.priority_span, "priority " + priority)]:
        assert text[span.column-1:span.end_column-1] == word
        assert span.source_name == "hook.nft"


@pytest.mark.parametrize("device", ['device "eth0"', "device $nic", 'devices = { "eth0", $nic, lan }', "devices = $nic"])
def test_devices_and_variable_priority(device):
    source = ('define nic = "eth1"\ndefine p = 0\n'
              f"table netdev t {{ chain c {{ type filter hook ingress {device} priority $p; }}; }}")
    entry, = parse_modular(source).declarations
    hook = entry.value
    assert isinstance(hook.priority, Variable) and hook.priority.name == "p"
    values = [v if isinstance(v, str) else (v.name, v.datatype) for v in hook.devices]
    assert values == (["eth0", ("nic", "ifname"), "lan"] if "{" in device else
                      [("nic", "ifname")] if "$" in device else ["eth0"])


@pytest.mark.parametrize("clause,message", [
    ("unknown", "unknown chain hook"),
    ('ingress device ""', "empty interface"),
    ('ingress device "1234567890123456"', "too long"),
    ('ingress devices = { "ok", "1234567890123456" }', "too long"),
])
def test_hook_errors(clause, message):
    with pytest.raises(SemanticError, match=message):
        parse_modular(f"chain netdev t c {{ type filter hook {clause} priority 0; }}")


@pytest.mark.parametrize("verb", ["add", "create", "delete", "destroy"])
def test_flowtable_uses_same_priority_semantics(verb):
    text = f"{verb} flowtable inet t f {{ hook ingress priority 0xffffffff; }}"
    entry, = parse_modular(text).declarations
    assert (entry.command, entry.value.flowtable, entry.value.priority) == (verb, "f", -1)


def test_delete_chain_and_numeric_overflow():
    source = "delete chain inet t c { type filter hook input priority -010; }"
    entry, = parse_modular(source).declarations
    assert entry.command == "delete" and entry.value.priority == -8
    with pytest.raises(SemanticError, match="invalid unsigned integer"):
        parse_modular(source.replace("-010", str(2**64)))


def test_multiple_commands_keep_scope_and_order():
    source = '''add secmark ip t a "one"
create secmark ip6 t b "two"
table inet x { chain c { type route hook output priority 0; }; }
'''
    entries = parse_modular(source).declarations
    assert [(e.family, e.table, e.command) for e in entries] == [
        ("ip", "t", "add"), ("ip6", "t", "create"), ("inet", "x", "add"),
    ]


def test_interface_byte_boundary_and_trailing_comma():
    text = 'chain netdev t c { type filter hook ingress devices = { "123456789012345", lan, } priority 0; }'
    entry, = parse_modular(text).declarations
    assert entry.value.devices == ("123456789012345", "lan")
    with pytest.raises(SemanticError, match="too long"):
        parse_modular(text.replace("123456789012345", "é" * 8))


def test_separated_synproxy_configuration_preserves_internal_separators():
    source = 'synproxy inet t sp { mss 1460; wscale 7; timestamp sack-perm; comment "ok"; }'
    entry, = parse_modular(source).declarations
    assert entry.value.options == [
        ["mss", "1460", ";", "wscale", "7", ";", "timestamp", "sack-perm"],
        ["comment", '"ok"'],
    ]
