from nftables_lark import build_control_flow_graph, lower_to_ir, optimize_ir, parse
from nftables_lark.execution_states import expand_execution_states
from nftables_lark.packet_propagation import propagate_packet_spaces
from nftables_lark.packet_space import IPv4PacketSpace


def _propagate(source):
    program = optimize_ir(lower_to_ir(parse(source, source_name="paths.nft"))).program
    graph = expand_execution_states(build_control_flow_graph(program, ("inet", "t"), "input"))
    report = propagate_packet_spaces(program, graph)
    assert not report.diagnostics
    return report


def _same_space(left, right):
    assert left.difference(right).is_empty()
    assert right.difference(left).is_empty()


def _edges(report, line):
    return {item.transition.kind: item.outgoing for item in report.transitions
            if item.transition.span and item.transition.span.line == line}


def test_exact_split_return_and_join_preserve_spaces():
    report = _propagate("""table inet t {
    chain inbound { type filter hook input priority 0; policy drop;
        ip saddr 192.0.2.0/24 jump helper;
        ip protocol tcp accept;
        return;
    }
    chain later { type filter hook input priority 10; policy accept; }
    chain helper {
        ip saddr 198.51.100.1 drop;
        ip saddr 192.0.2.0/24 return;
        counter;
    }
}
""")
    full = IPv4PacketSpace.full()
    assert len(report.entries) == 2
    for state in report.states:
        if state.state_id in report.entries:
            assert state.cfg_node == state.base_entry
            _same_space(state.incoming.space, full)

    first = _edges(report, 3)
    match, miss = first["match"].space, first["no-match"].space
    assert match.intersection(miss).is_empty()
    _same_space(match.union(miss), full)
    _same_space(first["jump"].space, match)
    _same_space(_edges(report, 10)["return"].space, match)
    joined, = [state for state in report.states if state.kind == "match" and state.span.line == 4]
    _same_space(joined.incoming.space, full)
    assert not joined.incoming.uncertainty
    assert {(item.code, item.span.source_name, item.span.line) for item in report.findings} == {
        ("unreachable-rule", "paths.nft", 11), ("empty-match", "paths.nft", 9),
    }
    assert all(not item.uncertainty for item in report.findings)


def test_unknown_edges_keep_the_incoming_bound_and_writes_widen_it():
    report = _propagate("""table inet t {
    chain inbound { type filter hook input priority 0; policy drop;
        ip saddr 192.0.2.0/24 jump helper;
        return;
    }
    chain helper {
        meta mark 1 counter;
        ip saddr 198.51.100.1 drop;
        ip daddr set 203.0.113.9;
        ip saddr 198.51.100.1 accept;
        notrack;
    }
}
""")
    matched = _edges(report, 3)["match"].space
    edges = _edges(report, 7)
    for kind in ("match", "no-match"):
        facts = edges[kind]
        _same_space(facts.space, matched)
        reason, = facts.uncertainty
        assert (reason.code, reason.span.source_name, reason.span.line) == (
            "packet-predicate-unsupported", "paths.nft", 7,
        )
    assert _edges(report, 8)["match"].space.is_empty()
    finding, = report.findings
    assert (finding.code, finding.span.line, finding.uncertainty) == ("empty-match", 8, edges["match"].uncertainty)

    widened = _edges(report, 9)["fallthrough"]
    _same_space(widened.space, IPv4PacketSpace.full())
    assert {reason.code for reason in widened.uncertainty} == {"packet-predicate-unsupported", "packet-write-unknown"}
    assert not _edges(report, 10)["match"].space.is_empty()
    boundary, = (state for state in report.states if state.boundary == "statement-flow-pending")
    _same_space(boundary.incoming.space, _edges(report, 10)["no-match"].space)
    assert boundary.incoming.uncertainty == widened.uncertainty


def test_static_map_updates_marks_by_key_and_preserves_them_on_miss():
    report = _propagate("""table inet t {
    map marks { type ipv4_addr : mark; elements = { 192.0.2.1 : 32, 192.0.2.2 : 64 }; }
    chain inbound { type filter hook input priority 0;
        meta mark set 7;
        meta mark set ip saddr map @marks;
        return;
    }
}
""")
    edges = _edges(report, 5)
    for edge in edges.values():
        assert not edge.uncertainty
    assert {(r.source.low, r.source.high, r.meta_mark.low, r.meta_mark.high)
            for r in edges["fallthrough"].space.regions} == {
        (3221225985, 3221225985, 32, 32), (3221225986, 3221225986, 64, 64),
    }
    miss = edges["lookup-miss"].space
    assert all(r.meta_mark.low == r.meta_mark.high == 7 for r in miss.regions)
    assert not any(r.source.low <= 3221225985 <= r.source.high
                   or r.source.low <= 3221225986 <= r.source.high for r in miss.regions)
    joined, = (state for state in report.states if state.kind == "verdict" and state.span.line == 6)
    _same_space(joined.incoming.space, miss.union(edges["fallthrough"].space))


def test_verdict_map_splits_concatenated_keys_and_keeps_edited_maps_approximate():
    report = _propagate("""table inet t {
    map actions { type ipv4_addr . inet_service : verdict;
                  elements = { 192.0.2.1 . 22 : accept, 192.0.2.1 . 443 : drop }; }
    map edited { type inet_service : verdict; elements = { 53 : accept }; }
    chain inbound { type filter hook input priority 0;
        ip saddr . tcp dport vmap @actions;
        udp dport vmap @edited;
    }
}
add element inet t edited { 123 : drop }
""")
    arms = [item for item in report.transitions if item.transition.span and item.transition.span.line == 6
            and item.transition.kind == "lookup-hit"]
    assert len(arms) == 2
    for arm, port in zip(arms, (22, 443)):
        region, = arm.outgoing.space.regions
        assert region.source.low == region.source.high == 3221225985
        assert region.destination_port.low == region.destination_port.high == port
        assert not arm.outgoing.uncertainty
    miss = _edges(report, 6)["lookup-miss"].space
    matched = arms[0].outgoing.space.union(arms[1].outgoing.space)
    assert matched.intersection(miss).is_empty()
    _same_space(miss.union(matched), IPv4PacketSpace.full())
    for item in report.transitions:
        if item.transition.span and item.transition.span.line == 7 and item.transition.kind.startswith("lookup-"):
            _same_space(item.outgoing.space, miss)
            reason, = item.outgoing.uncertainty
            assert reason.code == "packet-lookup-unknown"
            assert reason.previous_span.line == 10
