"""Batches 00-01 through 00-05. Exercise the real numbered grammar and LALR lookahead."""
from pathlib import Path
import re

import pytest
from lark import Token, UnexpectedInput, UnexpectedToken

from nftables_lark import parse_modular
from nftables_lark.modular import build_parser


def tokens(source):
    tree = parse_modular(source).tree
    return list(tree.scan_values(lambda item: isinstance(item, Token)))


@pytest.mark.parametrize("clause,word,keyword", [
    ("ah spi 1", "spi", "SPI"),
    ("arp operation 1", "operation", "OPERATION"),
    ("@nh,0,8 1", "nh", "NETWORK_HDR"),
    ("@ll,0,8 1", "ll", "LL_HDR"),
    ("comp cpi 1", "cpi", "CPI"),
    ("ct original packets 2", "original", "ORIGINAL"),
    ("counter packets 2", "packets", "PACKETS"),
    ("last used never", "never", "NEVER"),
    ("dccp dport 2", "dport", "DPORT"),
    ("dst nexthdr 1", "nexthdr", "NEXTHDR"),
    ("dup to 192.0.2.1", "to", "TO"),
    ("esp spi 1", "spi", "SPI"),
    ("ether saddr 00:11:22:33:44:55", "saddr", "SADDR"),
    ("fib saddr check 1", "check", "CHECK"),
    ("frag reserved2 0", "reserved2", "RESERVED2"),
    ('fwd to "eth0"', "to", "TO"),
    ("gre protocol 1", "protocol", "PROTOCOL"),
    ("gre ip ttl 1", "ttl", "TTL"),
    ("gretap ether daddr 00:11:22:33:44:55", "daddr", "DADDR"),
    ("jhash ip saddr mod 3 seed 4 offset 1 2", "seed", "SEED"),
    ("symhash mod 4 offset 1 2", "offset", "OFFSET"),
    ("hbh hdrlength 1", "hdrlength", "HDRLENGTH"),
    ("ip ttl 32", "ttl", "TTL"),
    ("ip option ra value 1", "value", "VALUE"),
    ("ip6 hoplimit 1", "hoplimit", "HOPLIMIT"),
    ("vlan pcp 1", "pcp", "PCP"),
    ("icmp code 1", "code", "CODE"),
    ("icmpv6 max-delay 1", "max-delay", "MAXDELAY"),
    ("igmp mrt 2", "mrt", "MRT"),
    ("ipsec in spnum 1 reqid 2", "reqid", "REQID"),
    ("ipsec out ip saddr 192.0.2.1", "out", "OUT"),
    ("limit rate 5/second burst 3 packets", "burst", "BURST"),
    ("meta nfproto ip", "nfproto", "NFPROTO"),
    ("meta secpath 1", "secpath", "IPSEC"),
    ("mh reserved 0", "reserved", "RESERVED"),
    ("snat to 192.0.2.1 persistent", "persistent", "PERSISTENT"),
    ("dnat ip to 192.0.2.1 fully-random", "fully-random", "FULLY_RANDOM"),
    ("masquerade persistent", "persistent", "PERSISTENT"),
    ("redirect to :80", "to", "TO"),
    ("numgen inc mod 4 offset 1 2", "inc", "INC"),
    ("numgen random mod 7 1", "mod", "MOD"),
    ('osf ttl loose name "Linux"', "loose", "LOOSE"),
    ('osf ttl skip version "Linux"', "skip", "SKIP"),
    ("quota over 10 kbytes used 5 bytes", "used", "USED"),
    ("queue num 3 bypass,fanout", "num", "QUEUENUM"),
    ("queue flags bypass to 3", "bypass", "BYPASS"),
    ("limit rate until 5/second burst 3 packets", "until", "UNTIL"),
    ("limit rate 2 mbytes/second", "rate", "RATE"),
    ("reject with icmpx type no-route", "icmpx", "ICMPX"),
    ("reset tcp option mss", "mss", "MSS"),
    ("rt ip nexthop 192.0.2.1", "nexthop", "NEXTHOP"),
    ("rt0 addr[0] 1", "addr", "ADDR"),
    ("rt2 addr 1", "addr", "ADDR"),
    ("srh tag 1", "tag", "TAG"),
    ("sctp vtag 1", "vtag", "VTAG"),
    ("sctp chunk data tsn 42", "tsn", "TSN"),
    ("sctp chunk init init-tag 1", "chunk", "CHUNK"),
    ('socket cgroupv2 level 1 "x"', "level", "LEVEL"),
    ("socket transparent 1", "transparent", "TRANSPARENT"),
    ("socket wildcard 0", "wildcard", "WILDCARD"),
    ("tcp option @mss,0,8 1", "mss", "MSS"),
    ("tproxy ip to 192.0.2.1:80", "to", "TO"),
    ("tproxy to :80", "to", "TO"),
    ("th dport 80", "dport", "DPORT"),
    ("udp length 8", "length", "LENGTH"),
    ("udplite csumcov 1", "csumcov", "CSUMCOV"),
    ('log prefix "ok" level debug', "debug", "DEBUG_TOKEN"),
    ("log flags tcp sequence,options level info", "info", "INFO"),
    ("log flags ip options group 4", "group", "GROUP"),
    ("synproxy mss 1460 wscale 7 timestamp sack-perm", "mss", "MSS"),
    ("synproxy maxseg 1200 sack-permitted", "sack-permitted", "SACK_PERM"),
    ("tunnel path 1", "path", "PATH"),
    ("tunnel id 2", "id", "ID"),
])
def test_scoped_keyword_then_jump_target(clause, word, keyword):
    stream = tokens(f"add rule ip t c {clause} jump {word}")
    assert [t.type for t in stream if t == word] == [keyword, "EXPR_STRING"]


@pytest.mark.parametrize("key,word", [
    ("label", "label"), ("direction", "original"), ("direction", "reply"),
])
def test_lookahead_closes_ct_before_rhs(key, word):
    source = f"add rule ip t c ct {key} {word}"
    rhs = tokens(source)[-1]
    assert rhs.type == "EXPR_STRING"
    assert source[rhs.start_pos:rhs.end_pos] == word
    assert (rhs.line, rhs.column) == (1, source.rindex(word) + 1)


@pytest.mark.parametrize("inner", [
    "destroy", "arp", "last", "ct mark", "ip ttl", "ip6 hoplimit",
    "gre ip ttl", "gretap ether daddr", "vlan pcp", "icmp code",
    "meta mark", "snat", "dnat", "ipsec", "numgen inc mod 4",
    "socket mark", "sctp chunk data tsn", "tcp dport", "meta secmark", "ct secmark",
    "rt mtu", "reset",
    "udp sport", "udplite dport", "th sport", "tunnel id", "ether type",
])
def test_keyword_or_nested_selector_restores_enclosing_ct(inner):
    stream = tokens(f"add rule ip t c ct mark set {inner} | label counter packets 2 jump label")
    assert [t.type for t in stream if t == "label"] == ["LABEL", "EXPR_STRING"]


def test_destroy_command_and_inner_counter_end_before_next_command():
    stream = tokens("destroy counter inet t mycount\nadd rule ip t c meta mark original")
    assert stream[0].type == "DESTROY"
    assert stream[-1].type == "EXPR_STRING"
    assert stream[-1].line == 2


@pytest.mark.parametrize("clause,expected", [
    ("counter name packets", "PACKETS"), ("dup to to", "TO"),
    ("counter name name", "NAME"),
    ("jhash seed mod 4 1", "SEED"), ("fwd to to", "TO"),
    ("snat to persistent", "PERSISTENT"), ("dnat to persistent", "PERSISTENT"),
    ("limit name burst", "BURST"), ("meta mark set nfproto", "NFPROTO"),
    ("quota name used", "USED"), ("tproxy to to", "TO"),
    ("log prefix level", "LEVEL"), ("synproxy name mss", "MSS"),
    ("tunnel name path", "PATH"),
])
def test_scoped_word_cannot_be_silently_lexed_as_an_identifier(clause, expected):
    with pytest.raises(UnexpectedToken) as error:
        parse_modular("add rule ip t c " + clause)
    assert error.value.token.type == expected


def test_quotes_and_keyword_prefixes_remain_names():
    stream = tokens('add rule ip t c counter name "packets" jump label.v1')
    assert [t.type for t in stream[-3:]] == ["QUOTED_STRING", "JUMP", "EXPR_STRING"]


def test_tcp_option_at_and_shared_transport_fields():
    stream = tokens("add rule ip t c tcp option @mss,0,8 1 tcp dport 80 jump nh")
    assert [t.type for t in stream if t in ("mss", "dport", "nh")] == [
        "MSS", "DPORT", "EXPR_STRING",
    ]


def test_failed_parse_does_not_leave_scopes_on_cached_parser():
    parser = build_parser()
    with pytest.raises(UnexpectedInput):
        parser.parse("destroy ct count")
    assert tokens("add rule inet t c meta mark original")[-1].type == "EXPR_STRING"
    assert build_parser() is parser


def test_interleaved_lexers_do_not_share_scope():
    parser = build_parser()
    a = parser.parse_interactive("add rule ip t c ct mark set label")
    b = parser.parse_interactive("add rule ip t c meta mark label")
    left, right = a.iter_parse(), b.iter_parse()
    for _ in range(8):
        next(left)
    assert list(right)[-1].type == "EXPR_STRING"
    assert list(left)[-1].type == "LABEL"
    a.feed_eof()
    b.feed_eof()


@pytest.mark.parametrize("fmt,word,kind", [
    ("json", "json", "JSON"), ("xml", "xml", "XML"), ("vm json", "vm", "VM"),
])
def test_export_format_scope_ends_at_command_boundary(fmt, word, kind):
    stream = tokens(f"export ruleset {fmt}\nadd table ip {word}")
    assert [(t.type, t.line) for t in stream if t == word] == [(kind, 1), ("EXPR_STRING", 2)]


@pytest.mark.parametrize("family,name", [("ip", "ttl"), ("ip6", "hoplimit")])
def test_family_keyword_closes_before_table_name(family, name):
    assert tokens(f"add table {family} {name}")[-1].type == "EXPR_STRING"


def test_forward_restores_scope_after_family_and_at_end():
    stream = tokens('add rule inet t c fwd ip to 192.0.2.1 device "eth0" jump to')
    assert [t.type for t in stream if t == "to"] == ["TO", "EXPR_STRING"]


def test_hash_error_does_not_reserve_seed_in_next_parse():
    with pytest.raises(UnexpectedToken):
        parse_modular("add rule inet t c jhash seed mod 4 1")
    assert tokens("add rule inet t c meta mark set seed")[-1].type == "EXPR_STRING"


@pytest.mark.parametrize("tunnel", ["gre", "gretap"])
def test_gre_scope_closes_before_inner_ip_header(tunnel):
    # Before IP shifts, the enclosing CT scope must already be visible
    # even though the tunnel production has not reduced.
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(f"add rule inet t c ct mark set {tunnel} ip ttl")
    scopes = [
        (t.value, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"ip", "ttl"}
    ]
    parser.feed_eof()
    assert scopes == [("ip", "CT"), ("ttl", "IP")]


@pytest.mark.parametrize("command,word,kind", [
    ("import ruleset json", "json", "JSON"),
    ("import vm json", "vm", "VM"),
    ("list tables", "tables", "TABLES"),
    ("list counters", "counters", "COUNTERS"),
    ("monitor destroy tables json", "tables", "TABLES"),
    ("monitor new rules xml", "new", "NEW"),
    ("monitor trace", "trace", "TRACE"),
    ("reset counters", "counters", "COUNTERS"),
    ("reset quotas", "quotas", "QUOTAS"),
    ("reset rules", "rules", "RULES"),
])
def test_command_scopes_end_before_next_table_name(command, word, kind):
    stream = tokens(f"{command}\nadd table ip {word}")
    assert [(t.type, t.line) for t in stream if t == word] == [(kind, 1), ("EXPR_STRING", 2)]


@pytest.mark.parametrize("policy", ["memory", "performance"])
def test_set_policy_does_not_reserve_following_chain_name(policy):
    stream = tokens(f"table ip t {{ set s {{ type ipv4_addr; policy {policy}; }}; "
                    f"chain {policy} {{ policy accept; }}; }}")
    assert [t.type for t in stream if t == policy] == [policy.upper(), "EXPR_STRING"]


@pytest.mark.parametrize("lhs", ["meta mark", "ct mark"])
def test_secpath_as_rhs_after_selector_reduction(lhs):
    text = f"add rule ip t c {lhs} secpath"
    rhs = tokens(text)[-1]
    assert rhs.type == "EXPR_STRING"
    assert text[rhs.start_pos:rhs.end_pos] == "secpath"


def test_meta_assignment_retains_secpath_alias_until_end_of_statement():
    stream = tokens("add rule ip t c meta mark set secpath jump secpath")
    assert [t.type for t in stream if t == "secpath"] == ["IPSEC", "EXPR_STRING"]


@pytest.mark.parametrize("verb", ["snat", "dnat"])
def test_nat_scope_survives_allocator_reduction_and_family(verb):
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(
        f"add rule inet t c {verb} ip to 192.0.2.1 persistent jump persistent"
    )
    scopes = [
        (t.value, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"ip", "to", "persistent"}
    ]
    parser.feed_eof()
    assert scopes == [
        ("ip", "STMT_NAT"), ("to", "STMT_NAT"),
        ("persistent", "STMT_NAT"), ("persistent", None),
    ]


def test_nested_ipsec_selector_returns_to_hash_before_modulus():
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(
        "add rule ip t c jhash ipsec in spi mod 4 1 jump spi"
    )
    scopes = [
        (t.type, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"in", "spi", "mod"}
    ]
    parser.feed_eof()
    assert scopes == [
        ("IN", "EXPR_IPSEC"), ("SPI", "EXPR_IPSEC"),
        ("MOD", "EXPR_HASH"), ("EXPR_STRING", None),
    ]


@pytest.mark.parametrize("clause,expected", [
    ("queue num 3 bypass,fanout", [
        ("num", "EXPR_QUEUE"), ("bypass", "EXPR_QUEUE"), ("fanout", "EXPR_QUEUE"),
    ]),
    ("queue flags bypass to 3", [("bypass", "EXPR_QUEUE"), ("to", "EXPR_QUEUE")]),
    ("limit rate 5/second burst 3 packets", [
        ("rate", "LIMIT"), ("second", "RATE"), ("burst", "RATE"), ("packets", "RATE"),
    ]),
    ("reject with tcp reset", [
        ("with", "STMT_REJECT"), ("tcp", "STMT_REJECT"), ("reset", "STMT_REJECT"),
    ]),
    ("sctp chunk data tsn 42", [
        ("chunk", "SCTP"), ("data", "EXPR_SCTP_CHUNK"), ("tsn", "EXPR_SCTP_CHUNK"),
    ]),
    ("tcp option @mss,0,8 1", [("option", "TCP"), ("mss", "TCP")]),
    ("tproxy ip to 192.0.2.1:80", [("ip", "STMT_TPROXY"), ("to", "STMT_TPROXY")]),
    ("@th,0,8 1", [("th", "AT"), ("0", "AT"), ("8", "AT")]),
    ("log flags tcp sequence,options level info", [
        ("sequence", "TCP"), ("options", "TCP"), ("level", "STMT_LOG"), ("info", "STMT_LOG"),
    ]),
    ("log flags ip options group 4", [("options", "IP"), ("group", "STMT_LOG")]),
    ("synproxy mss 1460 wscale 7 timestamp", [
        ("mss", "STMT_SYNPROXY"), ("wscale", "STMT_SYNPROXY"), ("timestamp", "STMT_SYNPROXY"),
    ]),
    ('xt match "a"', [("match", "XT"), ('"a"', "XT")]),
    ("th dport 80", [("dport", "EXPR_TH")]),
    ("udp sport 80", [("sport", "EXPR_UDP")]),
    ("udplite csumcov 8", [("csumcov", "EXPR_UDPLITE")]),
])
def test_nested_statement_scope_transitions(clause, expected):
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(f"add rule inet t c {clause} counter")
    words = {word for word, _ in expected} | {"counter"}
    actual = [
        (t.value, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in words
    ]
    parser.feed_eof()
    assert actual == [*expected, ("counter", None)]


def test_secmark_name_and_value_are_scoped_to_one_command():
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive('add secmark inet t sm "label"\nadd table ip sm')
    scopes = [
        (t.value, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"sm", '"label"'}
    ]
    parser.feed_eof()
    assert scopes == [("sm", "SECMARK"), ('"label"', "SECMARK"), ("sm", None)]


def test_missing_socket_level_does_not_leak_scope_to_next_parse():
    with pytest.raises(UnexpectedToken) as error:
        parse_modular('add rule ip t c socket cgroupv2 1 "x"')
    assert "LEVEL" in error.value.expected
    assert tokens("add table ip level")[-1].type == "EXPR_STRING"


def test_scanner_conditions_cover_bison_close_actions():
    from nftables_lark.scanner import _OPENERS

    bison = Path(__file__).resolve().parents[1] / "doc" / "parser_bison.y"
    conditions = re.findall(
        r"^close_scope_\w+\s*:\s*\{\s*scanner_pop_start_cond\([^,]+,\s*PARSER_SC_(\w+)",
        bison.read_text(encoding="utf-8"), re.MULTILINE,
    )
    assert set(conditions) == set(_OPENERS.values())


@pytest.mark.parametrize("kind", ["filter", "nat", "route"])
def test_chain_type_closes_before_hook_and_priority(kind):
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(
        f"chain ip t c {{ type {kind} hook output priority {kind}; }}"
    )
    trace = [
        (t.type, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {kind, "hook"}
    ]
    parser.feed_eof()
    assert trace == [(kind.upper(), "TYPE"), ("HOOK", None), ("STRING", None)]


def test_helper_type_survives_until_protocol_then_restores_ct():
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive('add ct helper inet t h { type "ftp" protocol udp; }')
    trace = [
        (t.type, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"protocol", "udp", "}"}
    ]
    parser.feed_eof()
    assert trace == [("PROTOCOL", "TYPE"), ("UDP", "TYPE"), ("RBRACE", "CT")]


def test_tunnel_recovers_after_inner_address_and_closes_at_command_end():
    from nftables_lark.scanner import _scope_after_reductions

    parser = build_parser().parse_interactive(
        "add tunnel inet t tun { id 1; ip daddr 192.0.2.1; ttl 5; }\nadd table ip ttl"
    )
    trace = [
        (t.type, _scope_after_reductions(parser.parser_state, t))
        for t in parser.iter_parse() if t.value in {"id", "daddr", "ttl"}
    ]
    parser.feed_eof()
    assert trace == [("ID", "TUNNEL"), ("DADDR", "IP"), ("TTL", "TUNNEL"), ("EXPR_STRING", None)]


@pytest.mark.parametrize("word", ["level", "info", "prefix"])
def test_quoted_log_keyword_and_next_parse_after_error(word):
    with pytest.raises(UnexpectedToken):
        parse_modular(f"add rule ip t c log prefix {word}")
    stream = tokens(f'add rule ip t c log prefix "{word}" jump {word}')
    assert [t.type for t in stream[-3:]] == ["QUOTED_STRING", "JUMP", "EXPR_STRING"]
