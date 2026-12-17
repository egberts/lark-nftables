from ipaddress import IPv4Address

from nftables_lark import lower_to_ir, optimize_ir, parse
from nftables_lark.packet_predicates import lower_packet_predicates
from nftables_lark.packet_space import TCP, UDP, IPv4PacketSpace, IPv4Region, Interval


def _space_at(source):
    program = optimize_ir(lower_to_ir(parse(source, source_name="predicates.nft"))).program
    return {predicate.span.line: predicate for predicate in lower_packet_predicates(program)}


def _matches(predicate, *, src="192.0.2.1", dst="198.51.100.1", protocol=TCP, sport=None, dport=None):
    def point(value):
        return Interval(value, value) if value is not None else None

    packet = IPv4Region(point(int(IPv4Address(src))), point(int(IPv4Address(dst))),
                        point(protocol), point(sport), point(dport))
    assert predicate.space is not None and predicate.diagnostic is None
    return not predicate.space.intersection(IPv4PacketSpace((packet,))).is_empty()


def test_lowers_addresses_protocols_ports_and_static_sets():
    predicates = _space_at("""define subnet = 192.0.2.0/25
define tls = 440 + 3
table inet t {
    set peers { type ipv4_addr; flags interval; elements = { $subnet, 192.0.2.200-192.0.2.210 }; }
    set services { typeof tcp dport; elements = { 80, $tls }; }
    chain c {
        ip saddr @peers accept;
        ip daddr $subnet accept;
        ip protocol { tcp, udp } accept;
        meta l4proto != 6 accept;
        tcp sport 10-20 accept;
        udp dport > 65534 accept;
        tcp dport != @services accept;
        udp dport < 0 accept;
        ip saddr 192.0.2.200-192.0.2.210 accept;
    }
}
""")
    assert len(predicates) == 9
    assert _matches(predicates[7], src="192.0.2.127")
    assert not _matches(predicates[7], src="192.0.2.128")
    assert _matches(predicates[7], src="192.0.2.210")
    assert not _matches(predicates[7], src="192.0.2.211")
    assert _matches(predicates[8], dst="192.0.2.127")
    assert not _matches(predicates[8], dst="192.0.2.128")
    assert _matches(predicates[9], protocol=UDP)
    assert not _matches(predicates[9], protocol=1)
    assert not _matches(predicates[10]) and _matches(predicates[10], protocol=1)
    assert _matches(predicates[11], sport=20, dport=0)
    assert not _matches(predicates[11], sport=21, dport=0)
    assert _matches(predicates[12], protocol=UDP, sport=0, dport=65535)
    assert not _matches(predicates[12], protocol=UDP, sport=0, dport=65534)
    assert _matches(predicates[13], sport=0, dport=81)
    assert not _matches(predicates[13], sport=0, dport=443)
    assert not _matches(predicates[13], protocol=UDP, sport=0, dport=81)
    assert not _matches(predicates[13])
    assert predicates[14].space.is_empty()
    assert _matches(predicates[15], src="192.0.2.200")
    assert not _matches(predicates[15], src="192.0.2.199")


def test_reports_unsupported_operands_and_unsafe_set_snapshots():
    predicates = _space_at("""table inet t {
    set ageing { type ipv4_addr; flags dynamic,timeout; }
    set edited { type ipv4_addr; elements = { 192.0.2.1 }; }
    set changed { type ipv4_addr; }
    set expires_soon { type ipv4_addr; elements = { 192.0.2.1 timeout 3s }; }
    chain c {
        ip6 saddr ::1 accept;
        tcp dport http accept;
        ip saddr != @ageing accept;
        ip saddr @edited accept;
        ip saddr @changed accept;
        ip saddr @expires_soon accept;
        add @changed { 192.0.2.1 };
    }
}
flush set inet t edited
""")
    assert len(predicates) == 6
    for predicate in predicates.values():
        assert predicate.space is None
        assert predicate.diagnostic.code == "packet-predicate-unsupported"
        assert predicate.diagnostic.span.source_name == "predicates.nft"
    assert predicates[7].diagnostic.span.column == 9
    assert predicates[8].diagnostic.span.column == 19
    assert predicates[9].diagnostic.previous_span.line == 2
    assert predicates[10].diagnostic.previous_span.line == 16
    assert predicates[11].diagnostic.previous_span.line == 13
    assert predicates[12].diagnostic.span.line == 5
