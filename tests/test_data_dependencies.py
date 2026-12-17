from nftables_lark import build_control_flow_graph, lower_to_ir, optimize_ir, parse
from nftables_lark.data_dependencies import identify_data_accesses
from nftables_lark.execution_states import expand_execution_states


def test_dda_keeps_caller_definitions_separate_and_reports_unknown_writes():
    document = parse("""table inet t {
    chain input { type filter hook input priority 0;
        meta mark set 1;
        jump check;
        meta mark set 2;
        jump check;
        ip ttl set 64;
        ip ttl 64 accept;
    }
    chain check { meta mark 1 counter; return; }
}
""", source_name="definitions.nft")
    program = optimize_ir(lower_to_ir(document)).program
    graph = expand_execution_states(build_control_flow_graph(program, ("inet", "t"), "input"))
    report = identify_data_accesses(graph)
    assert not report.diagnostics
    definitions = {definition.id: definition for definition in report.definitions}
    reads = [read for state in report.reaching_definitions for read in state.reads]
    marks = [read for read in reads if read.access.location.name == "meta mark"]
    assert len(marks) == 2 and all(read.definite for read in marks)
    assert {definitions[read.definition_ids[0]].span.line for read in marks} == {3, 5}
    ttl, = (read for read in reads if read.access.location.name == "ip ttl")
    assert not ttl.definite
    assert {definitions[definition_id].kind for definition_id in ttl.definition_ids} == {"incoming", "unknown"}
    unknown, = [definitions[definition_id] for definition_id in ttl.definition_ids
                if definitions[definition_id].kind == "unknown"]
    assert (unknown.span.source_name, unknown.span.line) == ("definitions.nft", 7)
    ttl_links = [link for link in report.definition_use_links if link.use == ttl.access]
    assert {link.definition.kind for link in ttl_links} == {"incoming", "unknown"}
    unknown_link, = [link for link in ttl_links if link.definition.kind == "unknown"]
    assert unknown_link.definition is unknown and not unknown_link.definite
    assert (unknown_link.use.span.source_name, unknown_link.use.span.line) == ("definitions.nft", 8)


def test_dda_flags_only_writes_overwritten_on_every_path_before_any_read():
    document = parse("""table inet t {
    map marks { type ipv4_addr : mark; }
    chain branching { type filter hook input priority 0;
        meta mark set 1;
        tcp dport 22 meta mark set 2 accept;
        meta mark set 3;
    }
    chain conditional { type filter hook input priority 1;
        meta mark set 4;
        meta mark set ip saddr map @marks;
        meta mark set 5;
    }
    chain escape { type filter hook input priority 2;
        meta mark set 6;
        tcp dport 22 accept;
        meta mark set 7;
    }
    chain used { type filter hook input priority 3;
        meta mark set 8;
        tcp dport 22 meta mark set (meta mark | 16) accept;
        meta mark set 9;
    }
    chain uncertain { type filter hook input priority 4;
        meta mark set 10;
        notrack;
        meta mark set 11;
    }
}
""", source_name="overwrites.nft")
    program = optimize_ir(lower_to_ir(document)).program
    graph = expand_execution_states(build_control_flow_graph(program, ("inet", "t"), "input"))
    report = identify_data_accesses(graph)
    assert not report.diagnostics
    assert {
        finding.definition.span.line: {replacement.span.line for replacement in finding.overwrites}
        for finding in report.overwritten_writes
    } == {4: {5, 6}, 9: {10, 11}, 10: {11}}
    assert all(finding.definition.span.source_name == "overwrites.nft" for finding in report.overwritten_writes)
    assert any(state.boundary == "statement-flow-pending" and state.statement.opcode == "notrack"
               for state in graph.states)
