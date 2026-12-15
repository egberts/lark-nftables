"""Parsing and native emission for the nft describe keyword."""
import pytest
from lark.exceptions import UnexpectedInput

from helpers import assert_round_trip
from nftables_lark import parse, parse_tree


@pytest.mark.parametrize("expression", [
    "mark",
    "0x20",
    '"eth0"',
    "eth*",
    "$symbol",
    "192.0.2.1",
    "2001:db8::1",
    "00:11:22:33:44:55",
    "ether saddr",
    "arp daddr ether",
    "ip saddr",
    "ip6 nexthdr",
    "tcp dport",
    "tcp option maxseg size",
    "ip option ra value",
    "dccp option 42",
    "sctp chunk data tsn",
    "vxlan ip daddr",
    "meta mark",
    "meta priority",
    "ct state",
    "ct original ip saddr",
    "ct reply proto-dst",
    "rt nexthop",
    "rt ip6 nexthop",
    "rt seg-left",
    "rt0 addr[1]",
    "rt2 addr",
    "rt4 sid[2]",
    "frag more-fragments",
    "exthdr frag",
    "exthdr rt",
    "tunnel id",
    "socket transparent",
    "socket cgroupv2 level 2",
    "fib saddr . mark oif",
    "osf ttl loose name",
    "numgen inc mod 10 offset 2",
    "symhash mod 10 offset 1",
    "jhash ip saddr . ip daddr mod 10 seed 42 offset 1",
    "ipsec in spnum 1 reqid",
    "ipsec out ip6 daddr",
    "(meta mark & 0xff)",
    "(meta mark | 1 << 3)",
    "(meta l4proto | tcp)",
])
def test_describe_primary_expression_round_trips(expression):
    source = f"describe {expression}"
    assert len(list(parse_tree(source).find_data("describe_cmd"))) == 1
    ast, generated = assert_round_trip(source)
    statement, = ast.statements
    assert statement.kind == "command"
    assert statement.tokens[0] == "describe"
    assert generated == source + "\n"


@pytest.mark.parametrize("raw, expected", [
    ("@nh,8,8", "@nh, 8, 8"),
    ("@th,16,16", "@th, 16, 16"),
    ("tcp option @mss,16,16", "tcp option @mss, 16, 16"),
])
def test_describe_emits_raw_selectors(raw, expected):
    _, generated = assert_round_trip(f"describe {raw}")
    assert generated == f"describe {expected}\n"


@pytest.mark.parametrize("source", [
    "describe",
    "describe table inet t",
    "describe tcp",
    "describe tcp dport 80",
    "describe tcp dport == 80",
    "describe ip saddr . ip daddr",
    "describe meta mark & 0xff",
    "describe (tcp dport == 80)",
    "describe (1 + 2)",
    "describe (",
    "describe { 1, 2 }",
    "describe @set",
    "describe @nh,8",
    "describe socket cgroupv2",
    "describe rt ip6",
    "describe exthdr rt4",
    "describe rt4 sid",
    "describe osf ttl name",
    "describe numgen invalid mod 4",
    "describe symhash 5",
    "describe ct reply",
    "describe tunnel",
    "describe tcp dport extra tokens accept",
])
def test_describe_rejects_invalid_arguments(source):
    with pytest.raises(UnexpectedInput):
        parse(source)


def test_describe_emits_native_syntax_in_a_command_file():
    source = "describe  tcp dport; monitor new rules json\ndescribe (meta mark & 0xff)"
    _, generated = assert_round_trip(source)
    assert generated == "describe tcp dport\n\nmonitor new rules json\n\ndescribe (meta mark & 0xff)\n"
