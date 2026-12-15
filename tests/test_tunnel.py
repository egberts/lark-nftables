"""Tunnel commands, nested protocol blocks, and native emission."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import emit, parse, parse_tree


@pytest.mark.parametrize("head", ["tunnel", "add tunnel", "create tunnel"])
@pytest.mark.parametrize("configuration", [
    "",
    "id 42; ip saddr 192.0.2.1; ip daddr $remote; sport 0x1000; dport 4789; ttl 64; tos 077;",
    'id 7; ip6 saddr [2001:db8::1]; ip6 daddr "2001:db8::2"; comment "IPv6";',
    "erspan {version 1; index 42;};",
    "erspan {version 2; direction ingress; id 3;};",
    "erspan {version 2; direction egress; id 4;};",
    "vxlan {gbp 0x123;};",
    'geneve {class 0x100 opt-type 7 data "00:11:22:33"; class 0x101 opt-type 8 data ffaa;};',
    'define local = 192.0.2.1; ip saddr $local; include "nested.nft"; comment old',
])
def test_tunnel_declarations_round_trip(head, configuration):
    source = f"{head} inet t.v2 overlay {{{configuration}}}"
    tree = parse_tree(source)
    assert len(list(tree.find_data("tunnel_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.tokens[:len(head.split())] == head.split()
    assert generated == source + "\n"


@pytest.mark.parametrize("head", ["tunnel", "add tunnel", "create tunnel"])
def test_tunnel_declarations_allow_the_default_family(head):
    source = f"{head} t overlay {{id 7;}}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("verb", ["delete", "destroy"])
@pytest.mark.parametrize("reference", ["t overlay", "ip6 t.v2 overlay.v2", "inet t handle 0x20"])
def test_tunnel_removal_round_trips(verb, reference):
    source = f"{verb} tunnel {reference}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("target", [
    "tunnel t overlay",
    "tunnel inet t.v2 overlay.v2",
    "tunnels",
    "tunnels netdev",
    "tunnels t",
    "tunnels inet t.v2",
    "tunnels table t",
    "tunnels table inet t",
])
def test_tunnel_list_scopes_round_trip(target):
    source = f"list {target}"
    _, generated = assert_round_trip(source)
    assert generated == source + "\n"


@pytest.mark.parametrize("source", [
    "tunnel inet t overlay",
    "add tunnel inet t overlay",
    "create tunnel inet t overlay",
    "replace tunnel inet t overlay {}",
    "delete tunnel inet t",
    "delete tunnel inet t overlay {}",
    "destroy tunnel inet t handle 2 {}",
    "list tunnel inet t",
    "list tunnel inet t handle 2",
    "list tunnels table inet",
    "tunnel inet t overlay { id -1; }",
    "tunnel inet t overlay { id 09; }",
    "tunnel inet t overlay { id 18446744073709551616; }",
    "tunnel inet t overlay { id 1 }",
    "tunnel inet t overlay { ip ttl 3; }",
    "tunnel inet t overlay { dport 42 ip daddr 192.0.2.1; }",
    "tunnel inet t overlay { erspan { direction unknown; }; }",
    "tunnel inet t overlay { vxlan { gbp 1 }; }",
    "tunnel inet t overlay { vxlan { id 1; }; }",
    "tunnel inet t overlay { geneve { class 1 data aa; }; }",
    "tunnel inet t overlay { geneve { class 1 opt-type 2 data; }; }",
    "tunnel inet t overlay { vxlan { gbp 1; };",
])
def test_tunnel_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


@pytest.mark.parametrize("head", ["table", "add table", "create table"])
def test_table_tunnel_options_are_emitted(head):
    source = (
        f'{head} inet t {{ tunnel overlay.v2 {{ id 7; '
        'geneve { class 0x100 opt-type 4 data "00:11:22:33"; }; comment "demo"; }; }'
    )
    ast, generated = assert_round_trip(source)
    assert "tunnel overlay.v2 {" in generated
    assert "id 7;" in generated
    assert 'geneve {class 0x100 opt-type 4 data "00:11:22:33";};' in generated
    assert 'comment "demo";' in generated
    if head == "table":
        tunnel, = ast.tables[0].objects
        assert (tunnel.kind, tunnel.name) == ("tunnel", "overlay.v2")
        assert [option[0] for option in tunnel.options] == ["id", "geneve", "comment"]


@pytest.mark.parametrize("protocol, fragment", [
    ("erspan", "version 2; direction egress; id 3;"),
    ("vxlan", "gbp 0x100;"),
    ("geneve", 'class 0x100 opt-type 4 data "00:11:22:33";'),
])
def test_nested_tunnel_blocks_can_include_options(tmp_path, protocol, fragment):
    source_name = tmp_path / "root.nft"
    (tmp_path / "options.nft").write_text(fragment, encoding="utf-8")
    source = f'tunnel inet t overlay {{ {protocol} {{ include "options.nft"; }}; }}'

    document = parse(source, source_name=str(source_name), resolve_includes=True, include_paths=[tmp_path])
    generated = emit(document)
    assert "include" not in generated
    assert fragment in generated
    assert emit(parse(generated)) == generated
