from collections import defaultdict
from dataclasses import replace

from nftables_lark import build_control_flow_graph, lower_to_ir, optimize_ir, parse
from nftables_lark.cfg_validation import validate_control_flow_graph
from nftables_lark.execution_states import expand_execution_states


def _cfg(source):
    program = optimize_ir(lower_to_ir(parse(source, source_name="cfg.nft"))).program
    graph = build_control_flow_graph(program, ("inet", "t"), "input")
    outgoing = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge)
    return graph, outgoing


def test_cfg_returns_use_the_saved_frame_or_the_entered_base_policy():
    graph, outgoing = _cfg("""table inet t {
    chain first { type filter hook input priority 0;
        policy drop;
        tcp dport 22 jump helper;
        tcp dport 80 jump helper;
        goto tail;
    }
    chain later { type filter hook input priority 10; policy accept; goto tail; }
    chain helper { goto tail; }
    chain tail { return; }
}
""")
    assert not graph.diagnostics
    assert [chain.name for chain in graph.chains] == ["first", "later", "helper", "tail"]
    jumps = [edge for edge in graph.edges if edge.kind == "jump"]
    assert len(jumps) == 2 and jumps[0].continuation != jumps[1].continuation
    assert all(edge.stack_action == "push" for edge in jumps)
    regular_ids = {chain.id for chain in graph.chains if chain.name in {"helper", "tail"}}
    returned, = (node for node in graph.nodes if node.kind == "verdict" and node.verdict == "return")
    assert returned.chain in regular_ids
    cases = outgoing[returned.id]
    assert {(edge.target, edge.continuation) for edge in cases if edge.stack_action == "pop"} == {
        (edge.continuation, edge.continuation) for edge in jumps
    }
    policy_by_outcome = {
        outgoing[edge.target][0].target: edge.base_chain for edge in cases if edge.stack_action == "empty"
    }
    assert policy_by_outcome == {"outcome:drop": graph.chains[0].id, "outcome:accept": graph.chains[1].id}
    drop_policy, = (node for node in graph.nodes if node.kind == "base-policy" and node.verdict == "drop")
    assert drop_policy.span.line == 3


def test_cfg_dispatches_named_and_inline_verdict_map_hits():
    graph, outgoing = _cfg("""table inet t {
    map ports { type inet_service : verdict; elements = { 22 : jump callee }; }
    chain inbound { type filter hook input priority 0;
        tcp dport vmap @ports;
        udp dport vmap { 53 : continue, 123 : return } counter;
        queue;
    }
    chain callee { counter; }
}
add element inet t ports { 443 : drop }
""")
    assert not graph.diagnostics
    nodes = {node.id: node for node in graph.nodes}
    named, inline = [node for node in graph.nodes if node.statement and node.statement.opcode == "vmap"]
    named_hits = {edge.key.value: edge.target for edge in outgoing[named.id] if edge.kind == "lookup-hit"}
    assert named_hits.keys() == {22, 443}
    jump, = outgoing[named_hits[22]]
    assert (jump.kind, jump.continuation, jump.target) == ("jump", inline.id, graph.chains[1].entry)
    assert graph.chains[1].name == "callee"
    implicit, = (node for node in graph.nodes if node.chain == graph.chains[1].id and node.kind == "chain-end")
    assert [(edge.kind, edge.target) for edge in outgoing[implicit.id]] == [("return", inline.id)]
    assert outgoing[named_hits[443]][0].target == "outcome:drop"

    inline_hits = {edge.key.value: edge.target for edge in outgoing[inline.id] if edge.kind == "lookup-hit"}
    assert inline_hits.keys() == {53, 123}
    continued, = outgoing[inline_hits[53]]
    assert continued.kind == "continue" and nodes[continued.target].statement.opcode == "counter"
    returned, = outgoing[inline_hits[123]]
    assert returned.kind == "apply-policy" and returned.stack_action == "empty"
    miss, = (edge for edge in outgoing[inline.id] if edge.kind == "lookup-miss")
    assert nodes[miss.target].verdict == "queue"
    assert outgoing[miss.target][0].target == "outcome:queue"
    assert all(edge.source in nodes and edge.target in nodes for edge in graph.edges)

    expanded = expand_execution_states(graph)
    states = {state.id: state for state in expanded.states}
    arm_lines = {}
    for transition in expanded.transitions:
        if transition.kind != "lookup-hit":
            continue
        lookup, arm = states[transition.source], states[transition.target]
        member = arm.verdict_map_arm
        assert lookup.statement is nodes[lookup.cfg_node].statement
        assert arm.lookup_node == lookup.cfg_node
        assert arm.stack == lookup.stack
        assert member is nodes[arm.cfg_node].verdict_map_arm
        assert member.key == transition.key
        assert member.value.span == arm.span
        arm_lines[member.key.value] = arm.span.line
    assert arm_lines == {22: 2, 443: 10, 53: 5, 123: 5}
    callee, = (state for state in expanded.states if state.cfg_node == jump.target)
    assert callee.stack == (jump.continuation,)


def test_cfg_validator_rejects_a_return_that_skips_the_inner_caller():
    graph, _ = _cfg("""table inet t {
    chain inbound { type filter hook input priority 0; jump outer; accept; }
    chain outer { jump inner; return; }
    chain inner { return; }
}
""")
    assert not graph.diagnostics
    outer_call, inner_call = [edge for edge in graph.edges if edge.kind == "jump"]
    inner_chain = next(chain for chain in graph.chains if chain.name == "inner")
    inner_return = next(node for node in graph.nodes if node.chain == inner_chain.id and node.kind == "verdict")
    wrong_edges = tuple(
        replace(edge, target=outer_call.continuation, continuation=outer_call.continuation)
        if edge.source == inner_return.id else edge for edge in graph.edges
    )
    diagnostic, = validate_control_flow_graph(replace(graph, edges=wrong_edges))
    assert diagnostic.code == "cfg-return-path"
    assert inner_call.continuation in diagnostic.message
    assert (diagnostic.span.source_name, diagnostic.span.line) == ("cfg.nft", 4)
    assert diagnostic.previous_span.line == 3


def test_cfg_validator_reports_dangling_and_cyclic_destinations():
    graph, _ = _cfg("""table inet t {
    chain inbound { type filter hook input priority 0; tcp dport 22 accept; }
}
""")
    assert not graph.diagnostics
    edges = tuple(
        replace(edge, target="missing") if edge.kind == "match" else
        replace(edge, target=edge.source) if edge.kind == "no-match" else edge
        for edge in graph.edges
    )
    diagnostics = validate_control_flow_graph(replace(graph, edges=edges))
    assert {d.code for d in diagnostics} == {
        "cfg-dangling-edge", "cfg-invalid-edge", "cfg-path-cycle", "cfg-incomplete-path",
    }
    assert all(d.span.source_name == "cfg.nft" and d.span.line == 2 for d in diagnostics)


def test_state_cycle_check_uses_reachable_transitions():
    cfg, _ = _cfg("""table inet t {
    chain inbound { type filter hook input priority 0; accept; goto first; }
    chain first { goto second; }
    chain second { goto first; }
}
""")
    graph = expand_execution_states(cfg)
    assert graph.entries
    assert [edge.kind for edge in graph.transitions] == ["fallthrough", "accept"]
    assert [item.code for item in graph.diagnostics] == ["cfg-transfer-cycle"]


def test_expansion_blocks_stack_growth_on_a_jump_parallel_to_a_goto():
    cfg, _ = _cfg("""table inet t {
    chain inbound { type filter hook input priority 0; goto first; }
    chain first {
        tcp dport 22 goto second;
        jump second;
    }
    chain second { goto first; }
}
""")
    graph = expand_execution_states(cfg)
    assert not graph.states and not graph.transitions
    diagnostic, = graph.diagnostics
    assert diagnostic.code == "cfg-transfer-cycle"
    assert diagnostic.previous_span.line == 4
