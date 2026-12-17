"""End-to-end tests for the standalone ``main.py`` CLI."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from nftables_lark import parse

REPO_ROOT = Path(__file__).resolve().parents[1]
MAIN = REPO_ROOT / "main.py"
SAMPLE = Path(__file__).with_name("sample.nft")


def run_cli(*arguments: str, stdin: str | None = None, cwd: Path | None = None):
    return subprocess.run(
        [sys.executable, str(MAIN), *arguments],
        input=stdin,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_check_mode():
    completed = run_cli(str(SAMPLE), "--check")
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.startswith("OK ")


def test_tree_mode_retains_production_names():
    completed = run_cli(str(SAMPLE), "--tree")
    assert completed.returncode == 0, completed.stderr
    assert "table_cmd" in completed.stdout
    assert "chain_decl" in completed.stdout


def test_list_tables_and_chains_include_chain_kinds_and_hooks():
    source = """table inet t {
    chain inbound {
        type filter hook input priority filter + 1;
        jump { return; };
    }
    chain helper { return; }
}
table ip t {}
add chain inet t helper
"""
    result = run_cli("-", "--list-tables", "--list-chains", "--json", stdin=source)
    assert result.returncode == 0, result.stderr
    listing = json.loads(result.stdout)
    assert [(table["family"], table["table"]) for table in listing["tables"]] == [("inet", "t"), ("ip", "t")]
    chains = {chain["name"]: chain for chain in listing["chains"]}
    assert len(listing["chains"]) == 3 and set(chains) == {"inbound", "helper", None}
    assert chains["inbound"]["kind"] == "base" and chains["inbound"]["hooks"] == ["input"]
    assert chains["helper"]["kind"] == "regular" and chains["helper"]["hooks"] == []
    assert chains[None]["kind"] == "regular" and chains[None]["span"]["source_name"] == "<stdin>"


def test_emit_mode_produces_reparseable_syntax():
    completed = run_cli(str(SAMPLE), "--emit", "-")
    assert completed.returncode == 0, completed.stderr
    assert parse(completed.stdout).tables


def test_stdin_mode():
    source = SAMPLE.read_text(encoding="utf-8")
    completed = run_cli("-", "--check", stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "OK <stdin>" in completed.stdout


def test_invalid_input_reports_location_and_fails():
    completed = run_cli("-", "--check", stdin="table inet t { chain c { %%% } }")
    assert completed.returncode == 1
    assert "<stdin>:1:" in completed.stderr
    assert "error:" in completed.stderr


def test_verbose_mode_reports_interpreter_and_lark():
    completed = run_cli(str(SAMPLE), "--check", "--verbose")
    assert completed.returncode == 0, completed.stderr
    assert "interpreter:" in completed.stderr
    assert "lark:" in completed.stderr


def test_json_mode_is_valid_json():
    completed = run_cli(str(SAMPLE), "--json")
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["tables"][0]["name"] == "filter"


def test_precompile_prints_scoped_sample_identifiers():
    completed = run_cli(str(SAMPLE), "--precompile")
    assert completed.returncode == 0, completed.stderr
    assert "Scoped definitions\n" in completed.stdout
    assert "Identifiers\n" in completed.stdout
    assert "symbol 0 [0] declare (table) filter [inet filter]" in completed.stdout
    assert "symbol 1 [1] declare (chain) input [inet filter]" in completed.stdout
    assert "Bindings\n  (none)\nDiagnostics\n  (none)\n" in completed.stdout


def test_precompile_json_links_bindings_and_diagnostics_to_identifiers():
    source = (
        'table inet t { chain c { jump next comment "@ignored"; goto missing; }; chain next { return; }; }\n'
        'add chain inet t next\n'
    )
    completed = run_cli("-", "--precompile", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    identifiers = {item["order"]: item["site"] for item in payload["identifiers"]}
    assert [site["name"] for site in identifiers.values()] == ["t", "c", "next", "missing", "next", "t", "next"]
    jump, goto, _ = payload["bindings"]
    assert identifiers[jump["identifier"]]["role"] == "jump"
    target = next(item for item in payload["definitions"] if item["symbol_id"] == jump["symbol_id"])
    assert identifiers[target["identifier"]]["name"] == "next"
    assert [(identifiers[site]["name"], identifiers[site]["declaration_form"])
            for site in target["declaration_sites"]] == [("next", "nested"), ("next", "explicit")]
    assert goto["status"] == "unresolved"
    assert payload["diagnostics"][0]["identifier"] == goto["identifier"]


def test_dump_pass1_reports_only_collection_results_in_json():
    source = "table inet t { chain c { jump missing; }; }\ncreate chain inet t c\n"
    completed = run_cli("-", "--dump-pass1", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert "bindings" not in payload
    identifiers = {item["order"]: item["site"] for item in payload["identifiers"]}
    assert any(site["name"] == "missing" for site in identifiers.values())
    diagnostic, = payload["diagnostics"]
    assert diagnostic["code"] == "duplicate-create"
    assert identifiers[diagnostic["identifier"]]["span"]["line"] == 2
    assert identifiers[diagnostic["previous_identifier"]]["span"]["line"] == 1


def test_dump_pass1_list_views_group_every_named_resource_by_kind():
    source = """define local = 1
table inet sample {
    chain input { meter rate { counter }; }
    set peers { type ipv4_addr; }
    map services { type inet_service : verdict; }
    counter hits { }
    quota budget { }
    limit pace { }
    secmark labels { }
    synproxy guard { }
    flowtable fast { }
    tunnel encapsulation { id 1; }
    ct helper ftp { }
    ct timeout lifetime { }
    ct expectation expected { }
    ct count connections { }
}
add table inet sample
table ip sample { chain input { return; }; }
"""
    completed = run_cli("-", "--dump-pass1", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    views = report["list_views"]
    expected = {
        "list tables": ["sample", "sample"], "list chains": ["input", "input"],
        "list maps": ["services"], "list sets": ["peers"], "list counters": ["hits"],
        "list quotas": ["budget"], "list limits": ["pace"], "list secmarks": ["labels"],
        "list synproxys": ["guard"], "list flowtables": ["fast"], "list meters": ["rate"],
        "list flow tables": ["rate"], "list tunnels": ["encapsulation"], "list ct helpers": ["ftp"],
        "list ct timeout": ["lifetime"], "list ct expectation": ["expected"],
        "list ct counts": ["connections"],
    }
    assert {name: [entry["name"] for entry in views[name]["entries"]] for name in expected} == expected
    assert [entry["named_command"] for entry in views["list chains"]["entries"]] == [
        "list chain inet sample input", "list chain ip sample input",
    ]
    assert views["list ct helpers"]["scope_syntax"] == "table FAMILY TABLE"
    assert views["list flow tables"] == views["list meters"]
    assert len(views["list ruleset"]["entries"]) == len(report["definitions"]) - 1
    assert "unavailable" in views["list hooks"]


def test_duplicate_create_text_shows_both_locations():
    completed = run_cli("-", "--precompile", stdin="add table inet t\ncreate table inet t\n")
    assert completed.returncode == 0, completed.stderr
    assert "duplicate-create" in completed.stdout
    assert "at <stdin>:2:19 (first declared at <stdin>:1:16)" in completed.stdout


def test_dump_pass2_text_shows_each_declaration_location(tmp_path):
    fragment = tmp_path / "chains.nft"
    fragment.write_text("add chain inet t next\n", encoding="utf-8")
    source = ('table inet t { chain c { jump next; }; chain next { return; }; }\n'
              'include "chains.nft"\n')
    completed = run_cli("-", "--dump-pass2", "-I", str(tmp_path), stdin=source)
    assert completed.returncode == 0, completed.stderr
    lines = completed.stdout.splitlines()
    use = next(index for index, line in enumerate(lines) if "jump (chain) next" in line)
    assert "[inet t] at <stdin>:1:31 — resolved -> symbol 2" in lines[use]
    assert "symbol 2" in lines[use + 1] and "at <stdin>:1:46" in lines[use + 1]
    assert "symbol 2" in lines[use + 2] and f"at {fragment}:1:18" in lines[use + 2]


def test_dump_pass2_json_preserves_unresolved_and_ambiguous_bindings():
    source = """table inet t {
    chain c { ip saddr @peers; jump missing; }
    set peers { type ipv4_addr; }
    map peers { type ipv4_addr : verdict; }
}
"""
    completed = run_cli("-", "--dump-pass2", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    lookup, jump = report["bindings"]
    assert lookup["status"] == "ambiguous" and lookup["symbol_id"] is None
    assert lookup["reference"]["site"]["span"]["line"] == 2
    assert [[site["site"]["span"]["line"] for site in candidate["declaration_sites"]]
            for candidate in lookup["candidates"]] == [[3], [4]]
    assert jump["status"] == "unresolved" and jump["candidates"] == []
    assert [diagnostic["span"]["line"] for diagnostic in report["diagnostics"]] == [2, 2]


def test_dump_pass2_reports_context_at_the_included_rule(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("meta l4proto udp tcp dport 443 accept;\n", encoding="utf-8")
    source = 'table inet t { chain c { include "rules.nft"; } }\n'
    options = ("-", "--dump-pass2", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert f"protocol-context — tcp conflicts with the transport protocol in this rule at {fragment}:1:18" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    diagnostic, = json.loads(completed.stdout)["diagnostics"]
    assert diagnostic["identifier"] is None
    assert diagnostic["code"] == "protocol-context"
    assert diagnostic["span"]["source_name"] == str(fragment)
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (1, 18)


def test_dump_pass2_reports_declared_and_inferred_datatypes():
    source = """table inet t {
    set peers { type ipv4_addr; }
    map routes {
        typeof ip saddr . tcp dport : ip6 daddr;
        elements = { 192.0.2.1 . 443 : 192.0.2.2 };
    }
}
"""
    completed = run_cli("-", "--dump-pass2", stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "declared type ipv4_addr -> ipv4_addr" in completed.stdout
    assert "inferred typeof ip saddr . tcp dport : ip6 daddr -> ipv4_addr . inet_service : ipv6_addr" in completed.stdout
    assert "element-type-mismatch" in completed.stdout
    assert "expected ipv6_addr, got an ipv4_addr literal ('192.0.2.2') at <stdin>:5:40" in completed.stdout

    completed = run_cli("-", "--dump-pass2", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    declared, inferred = payload["datatypes"]
    assert declared["clause"]["origin"] == "type"
    assert declared["key_types"] == ["ipv4_addr"] and declared["value_types"] is None
    assert inferred["clause"]["origin"] == "typeof"
    assert inferred["key_types"] == ["ipv4_addr", "inet_service"]
    assert inferred["value_types"] == ["ipv6_addr"]
    diagnostic, = payload["diagnostics"]
    assert diagnostic["code"] == "element-type-mismatch"
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (5, 40)


def test_dump_pass3_reports_included_operand_locations(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("tcp dport 70000 accept;\n", encoding="utf-8")
    source = 'table inet t { chain c { include "rules.nft"; } }\n'
    options = ("-", "--dump-pass3", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert f"at {fragment}:1:11" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["rules"] == report["operations"] == 1
    diagnostic, = report["diagnostics"]
    assert diagnostic["code"] == "match-type-mismatch"
    assert diagnostic["span"]["source_name"] == str(fragment)
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (1, 11)


def test_dump_pass4_reports_folds_and_failures_in_included_rules(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("meta mark set ($BASE + 2);\ntcp dport (1 << 5000) accept;\n", encoding="utf-8")
    source = 'define BASE = 20\ntable inet t { chain c { include "rules.nft"; } }\n'
    options = ("-", "--dump-pass4", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert f"($BASE + 2) -> 22 at {fragment}:1:16" in completed.stdout
    assert f"at {fragment}:2:12" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    folded, = report["folded"]
    assert folded["value_text"] == "22"
    assert folded["expression"]["span"]["source_name"] == str(fragment)
    diagnostic, = report["diagnostics"]
    assert diagnostic["code"] == "constant-evaluation"
    assert diagnostic["span"]["source_name"] == str(fragment)
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (2, 12)


def test_dump_pass5_reports_included_targets_and_continuations(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("jump target;\njump missing;\n", encoding="utf-8")
    source = 'table inet t { chain c { include "rules.nft"; }; chain target { return; }; }\n'
    options = ("-", "--dump-pass5", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "jump -> inet t target (symbol " in completed.stdout
    assert f"save next rule at {fragment}:2:1" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    jump, = report["rules"][0]["verdicts"]
    assert jump["target"]["name"] == "target"
    assert jump["continuation"]["span"]["line"] == 2
    diagnostic, = report["diagnostics"]
    assert diagnostic["code"] == "unresolved-chain-target"
    assert diagnostic["span"]["source_name"] == str(fragment)
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (2, 6)


def test_dump_pass6_reports_circular_dependencies_in_included_rules(tmp_path):
    fragment = tmp_path / "loop.nft"
    fragment.write_text("jump a;\n", encoding="utf-8")
    source = 'table inet t { chain a { goto b; }; chain b { include "loop.nft"; }; }\n'
    options = ("-", "--dump-pass6", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "circular-dependency" in completed.stdout
    assert f"(jump) at {fragment}:1:6" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    diagnostic, = json.loads(completed.stdout)["diagnostics"]
    assert diagnostic["code"] == "circular-dependency"
    assert diagnostic["span"]["source_name"] == str(fragment)
    assert (diagnostic["span"]["line"], diagnostic["span"]["column"]) == (1, 6)
    assert [step["role"] for step in diagnostic["steps"]] == ["contains-rule", "goto", "contains-rule", "jump"]


def test_dump_pass7_reports_rules_and_related_locations_across_includes(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("tcp dport 443 drop;\n", encoding="utf-8")
    source = 'table inet t { chain c { tcp dport 443 accept; include "rules.nft"; }; }\n'
    options = ("-", "--dump-pass7", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "unreachable-rule [inet t c]" in completed.stdout
    assert f"{fragment}:1:1 (related source at <stdin>:1:26)" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    finding, = json.loads(completed.stdout)["findings"]
    assert finding["code"] == "unreachable-rule"
    assert finding["span"]["source_name"] == str(fragment)
    assert finding["related_span"]["source_name"] == "<stdin>"


def test_dump_pass8_preserves_included_statement_locations(tmp_path):
    fragment = tmp_path / "rule.nft"
    fragment.write_text("tcp dport 443 accept;\n", encoding="utf-8")
    source = 'table inet t { chain c { include "rule.nft"; }; }\n'
    options = ("-", "--dump-pass8", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert f"match tcp dport 443 at {fragment}:1:1" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    program = json.loads(completed.stdout)
    rule, = program["rules"]
    match, verdict = rule["statements"]
    assert rule["span"]["source_name"] == str(fragment)
    assert match["operations"][0]["left"]["datatype"] == "inet_service"
    assert match["operations"][0]["right"][0]["value"] == 443
    assert (verdict["span"]["line"], verdict["span"]["column"]) == (1, 15)
    assert not program["diagnostics"]


def test_dump_pass9_reports_rewrites_in_included_files(tmp_path):
    fragment = tmp_path / "expr.nft"
    fragment.write_text("meta mark set (meta mark | 0);\n", encoding="utf-8")
    source = 'table inet t { chain c { include "expr.nft"; }; }\n'
    options = ("-", "--dump-pass9", "-I", str(tmp_path))
    completed = run_cli(*options, stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert f"at {fragment}:1:16" in completed.stdout
    assert "(meta mark | 0) -> meta mark" in completed.stdout

    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    program = json.loads(completed.stdout)
    opportunity, = program["opportunities"]
    assert opportunity["code"] == "identity-operation"
    assert opportunity["span"]["source_name"] == str(fragment)
    operand, = program["rules"][0]["statements"][0]["operations"][0]["right"]
    assert operand["kind"] == "selector" and operand["value"] == "meta mark"


def test_dump_cfg_scopes_edges_and_preserves_included_locations(tmp_path):
    fragment = tmp_path / "rules.nft"
    fragment.write_text("tcp dport { 443, 443 } counter accept;\n", encoding="utf-8")
    source = """table inet t {
  chain inbound {
    type filter hook input priority 0; policy drop;
    include "rules.nft";
    jump regular;
  }
  chain outbound { type filter hook output priority 0; drop; }
  chain regular { goto end; }
  chain end { return; }
  chain unused { drop; }
}
table ip t { chain other { type filter hook input priority 0; drop; } }
"""
    options = ("-", "--dump-cfg", "--cfg-table", "inet", "t", "--cfg-hook", "input", "-I", str(tmp_path))
    completed = run_cli(*options, "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    graph = json.loads(completed.stdout)
    assert not graph["diagnostics"]
    assert [chain["name"] for chain in graph["chains"]] == ["inbound", "regular", "end"]
    assert graph["entries"] == [graph["chains"][0]["entry"]]

    nodes = {node["id"]: node for node in graph["nodes"]}
    statements = {node["statement"]["opcode"]: node for node in nodes.values() if node["statement"]}
    match = statements["tcp"]
    assert match["statement"]["operations"][0]["right"][0]["value"] == 443
    outgoing = {edge["kind"]: edge for edge in graph["edges"] if edge["source"] == match["id"]}
    assert outgoing["match"]["target"] == statements["counter"]["id"]
    assert outgoing["no-match"]["target"] == statements["jump"]["id"]
    assert outgoing["no-match"]["span"]["source_name"] == str(fragment)
    assert nodes[outgoing["no-match"]["target"]]["span"]["source_name"] == "<stdin>"
    jump, = (edge for edge in graph["edges"] if edge["source"] == statements["jump"]["id"])
    goto, = (edge for edge in graph["edges"] if edge["source"] == statements["goto"]["id"])
    returned, = (edge for edge in graph["edges"] if edge["source"] == statements["return"]["id"])
    assert (jump["kind"], jump["stack_action"], jump["continuation"]) == (
        "jump", "push", f"{graph['chains'][0]['id']}:end",
    )
    assert (goto["kind"], goto["stack_action"], goto["continuation"]) == ("goto", "preserve", None)
    assert (returned["kind"], returned["stack_action"], returned["target"]) == ("return", "pop", jump["continuation"])
    policy, = (edge for edge in graph["edges"] if edge["source"] == returned["target"])
    assert (policy["kind"], policy["stack_action"], policy["base_chain"]) == (
        "apply-policy", "empty", graph["chains"][0]["id"],
    )
    assert all(edge["source"] in nodes and edge["target"] in nodes for edge in graph["edges"])


def test_dump_cfg_leaves_unknown_rule_order_open():
    source = """table inet t { chain c { type filter hook input priority 0; tcp dport 22 accept; } }
add rule inet t c position 7 drop
"""
    result = run_cli("-", "--dump-cfg", "--cfg-table", "inet", "t", "--cfg-hook", "input", "--json", stdin=source)
    assert result.returncode == 0, result.stderr
    graph = json.loads(result.stdout)
    assert not graph["edges"]
    entry, = graph["nodes"]
    assert entry["boundary"] == "pending-ruleset"
    diagnostic, = graph["diagnostics"]
    assert diagnostic["code"] == "cfg-pending-order"
    assert diagnostic["span"]["line"] == 2


def test_dump_cfg_reports_source_locations_for_a_recursive_verdict_map_transfer():
    source = """table inet t {
  chain inbound { type filter hook input priority 0; jump first; }
  chain first { tcp dport vmap { 22 : jump second }; }
  chain second { goto first; }
}
"""
    args = ("-", "--dump-cfg", "--cfg-table", "inet", "t", "--cfg-hook", "input")
    result = run_cli(*args, stdin=source)
    assert result.returncode == 0, result.stderr
    assert "cfg-transfer-cycle — recursive chain transfer first -> second -> first" in result.stdout
    assert "at <stdin>:4:" in result.stdout
    assert "(related source at <stdin>:3:" in result.stdout

    states = run_cli("-", "--dump-states", *args[2:], "--json", stdin=source)
    assert states.returncode == 0, states.stderr
    expanded = json.loads(states.stdout)
    assert expanded["entries"] == expanded["states"] == expanded["transitions"] == []
    diagnostic, = expanded["diagnostics"]
    assert diagnostic["code"] == "cfg-transfer-cycle" and diagnostic["span"]["line"] == 4


def test_dump_states_preserves_nested_continuations_and_base_chain_identity():
    source = """table inet t {
  chain first { type filter hook input priority 0; policy drop; jump helper; jump helper; goto tail; }
  chain second { type filter hook input priority 10; policy accept; goto tail; }
  chain helper { jump inner; goto tail; }
  chain inner { return; }
  chain tail { return; }
}
"""
    args = ("-", "--dump-states", "--cfg-table", "inet", "t", "--cfg-hook", "input")
    result = run_cli(*args, "--json", stdin=source)
    assert result.returncode == 0, result.stderr
    graph = json.loads(result.stdout)
    assert not graph["diagnostics"]
    states = {state["id"]: state for state in graph["states"]}
    roots = [states[entry]["base_entry"] for entry in graph["entries"]]
    assert len(roots) == 2
    inner = [state for state in states.values() if state["verdict"] == "return" and state["span"]["line"] == 5]
    assert len(inner) == 2 and len({state["cfg_node"] for state in inner}) == 1
    assert all(len(state["stack"]) == 2 for state in inner)
    assert inner[0]["stack"][0] != inner[1]["stack"][0]
    for state in inner:
        edge, = (edge for edge in graph["transitions"] if edge["source"] == state["id"])
        target = states[edge["target"]]
        assert edge["kind"] == "return"
        assert (target["cfg_node"], target["stack"]) == (state["stack"][-1], state["stack"][:-1])

    empty_tail = [state for state in states.values() if state["verdict"] == "return"
                  and state["span"]["line"] == 6 and not state["stack"]]
    assert len(empty_tail) == 2 and len({state["cfg_node"] for state in empty_tail}) == 1
    for state in empty_tail:
        edge, = (edge for edge in graph["transitions"] if edge["source"] == state["id"])
        assert edge["kind"] == "apply-policy"
        assert states[edge["target"]]["verdict"] == ("drop" if state["base_entry"] == roots[0] else "accept")


def test_dump_states_reports_a_cycle_with_the_same_saved_stack():
    source = """table inet t {
  chain inbound { type filter hook input priority 0; jump first; }
  chain first { goto second; }
  chain second { goto first; }
}
"""
    args = ("-", "--dump-states", "--cfg-table", "inet", "t", "--cfg-hook", "input")
    result = run_cli(*args, "--json", stdin=source)
    assert result.returncode == 0, result.stderr
    graph = json.loads(result.stdout)
    first, second = [edge for edge in graph["transitions"] if edge["kind"] == "goto"]
    cycle_nodes = [second["target"], first["source"], first["target"], second["source"]]
    transitions = {(edge["source"], edge["target"]): edge for edge in graph["transitions"]}
    cycle = [transitions[pair] for pair in zip(cycle_nodes, cycle_nodes[1:] + cycle_nodes[:1])]
    assert [edge["kind"] for edge in cycle] == ["fallthrough", "goto", "fallthrough", "goto"]
    states = {state["id"]: state for state in graph["states"]}
    stack = states[first["source"]]["stack"]
    assert len(stack) == 1 and all(states[node]["stack"] == stack for node in cycle_nodes)

    diagnostic, = [item for item in graph["diagnostics"] if item["code"] == "state-cycle"]
    assert diagnostic["span"] == second["span"] and diagnostic["span"]["line"] == 4
    assert diagnostic["previous_span"] == cycle[0]["span"] and diagnostic["previous_span"]["line"] == 3
    assert diagnostic["span"]["source_name"] == "<stdin>"
    text = run_cli(*args, stdin=source)
    assert text.returncode == 0, text.stderr
    witness = cycle_nodes[0] + "".join(f" --{edge['kind']}--> {edge['target']}" for edge in cycle)
    assert f"state-cycle — execution state cycle {witness}" in text.stdout
    assert "at <stdin>:4:" in text.stdout and "(related source at <stdin>:3:" in text.stdout

    dag = run_cli("-", "--dump-dag", *args[2:], "--json", stdin=source)
    assert dag.returncode == 0, dag.stderr
    unordered = json.loads(dag.stdout)
    assert unordered.pop("order") is None
    assert unordered == graph


def test_dump_dag_orders_shared_continuation_after_its_predecessors():
    source = """table inet t {
  chain inbound {
    type filter hook input priority 0;
    tcp dport 22 jump worker;
    accept;
  }
  chain worker { counter; return; }
}
"""
    scope = ("--cfg-table", "inet", "t", "--cfg-hook", "input")
    expanded = run_cli("-", "--dump-states", *scope, "--json", stdin=source)
    ordered = run_cli("-", "--dump-dag", *scope, "--json", stdin=source)
    assert expanded.returncode == 0, expanded.stderr
    assert ordered.returncode == 0, ordered.stderr
    original, dag = json.loads(expanded.stdout), json.loads(ordered.stdout)
    assert not dag["diagnostics"]
    order = dag.pop("order")
    assert [state["id"] for state in dag["states"]] == order
    assert [state["id"] for state in original["states"]] != order
    ranks = {state_id: index for index, state_id in enumerate(order)}
    assert all(ranks[edge["source"]] < ranks[edge["target"]] for edge in dag["transitions"])
    assert {state["id"]: state for state in dag.pop("states")} == {
        state["id"]: state for state in original.pop("states")
    }
    assert dag == original

    text = run_cli("-", "--dump-dag", *scope, stdin=source)
    assert text.returncode == 0, text.stderr
    assert "States in topological order" in text.stdout
    assert "state-" in text.stdout and "--return-->" in text.stdout
    assert "| tcp dport 22" in text.stdout


def test_egbert_forward_dag_resolves_fixture_includes_from_working_directory():
    fixture = Path(__file__).resolve().with_name("egbert.net")
    scope = ("--cfg-table", "inet", "filter", "--cfg-hook", "forward", "--json")
    expanded = run_cli("nftables.nft", "--dump-states", *scope, cwd=fixture)
    ordered = run_cli("nftables.nft", "--dump-dag", *scope, cwd=fixture)
    assert expanded.returncode == 0, expanded.stderr
    assert ordered.returncode == 0, ordered.stderr

    original, dag = json.loads(expanded.stdout), json.loads(ordered.stdout)
    assert not dag["diagnostics"]
    order = dag.pop("order")
    assert [state["id"] for state in dag["states"]] == order
    assert len(order) == len(set(order)) == 541
    assert len(dag["transitions"]) == 745
    ranks = {state_id: index for index, state_id in enumerate(order)}
    assert all(ranks[edge["source"]] < ranks[edge["target"]] for edge in dag["transitions"])
    statements = [state for state in dag["states"] if state["statement"] is not None]
    assert all(state["span"] == state["statement"]["span"] for state in statements)
    assert any(state["stack"] and Path(state["span"]["source_name"]).name == "filter-bad-packets.nft"
               for state in statements)
    assert {state["id"]: state for state in dag.pop("states")} == {
        state["id"]: state for state in original.pop("states")
    }
    assert dag == original


def test_dump_dda_reports_lookup_reads_and_mark_writes():
    source = """table inet t {
    set ports { type inet_service; }
    map marks { type ipv4_addr : mark; }
    chain input {
        type filter hook input priority filter + 1; policy drop;
        meta mark set 9 tcp dport @ports meta mark set ip saddr map @marks;
        ct mark set (mark | 2);
        mark 3 accept;
    }
}
"""
    result = run_cli("-", "--dump-dda", "--cfg-table", "inet", "t", "--cfg-hook", "input", "--json",
                     stdin=source)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert not report["diagnostics"]
    assert [state["state_id"] for state in report["accesses"]] == report["order"]
    predicate, lookup, assignment, match = [state for state in report["accesses"] if state["reads"]]
    assert [read["location"]["name"] for read in predicate["reads"]] == ["tcp dport", "ports"]
    assert predicate["reads"][1]["location"]["symbol_id"]
    assert [read["location"]["name"] for read in lookup["reads"]] == ["ip saddr", "marks"]
    assert lookup["reads"][1]["location"]["symbol_id"] != predicate["reads"][1]["location"]["symbol_id"]
    write, = lookup["writes"]
    assert write["location"] == {"kind": "packet-metadata", "name": "meta mark", "symbol_id": None}
    assert write["condition"] == "lookup-hit" and write["span"]["line"] == 6
    assert [read["location"] for read in assignment["reads"]] == [write["location"]]
    assert [read["location"] for read in match["reads"]] == [write["location"]]
    ct_write, = assignment["writes"]
    assert ct_write["location"]["kind"] == "connection-metadata"
    assert ct_write["location"]["name"] == "ct mark" and ct_write["condition"] is None
    assert ct_write["span"]["source_name"] == "<stdin>" and ct_write["span"]["line"] == 7
    entry, = report["entry_definitions"]
    assert entry["state_id"] == report["order"][0]
    assert sum(definition["location"] == write["location"] for definition in entry["definitions"]) == 1
    edges = report["transitions"]
    lookup_edges = {edge["kind"]: edge for edge in edges if edge["source"] == lookup["state_id"]}
    hit = lookup_edges["fallthrough"]
    miss = lookup_edges["lookup-miss"]
    assert hit["target"] == miss["target"] == assignment["state_id"]
    generated, = hit["generated"]
    assert generated["location"] == write["location"]
    assert generated["state_id"] == lookup["state_id"] and generated["span"] == write["span"]
    assert not hit["preserved"]
    assert not miss["generated"] and miss["preserved"] == [write["location"]]

    prior, = [state for state in report["accesses"] if state["writes"] and state["state_id"] not in {
        lookup["state_id"], assignment["state_id"],
    }]
    prior_edge, = (edge for edge in edges if edge["source"] == prior["state_id"])
    assert prior_edge["target"] == predicate["state_id"]
    assert prior_edge["generated"][0]["location"] == write["location"]
    failed_match, = (edge for edge in edges
                     if edge["source"] == predicate["state_id"] and edge["kind"] == "no-match")
    assert failed_match["target"] == assignment["state_id"] and not failed_match["generated"]
    definitions = {item["id"]: item for item in report["definitions"]}
    reaching = {state["state_id"]: state for state in report["reaching_definitions"]}
    joined, = reaching[assignment["state_id"]]["reads"]
    assert not joined["definite"]
    assert set(joined["definition_ids"]) == {generated["id"], prior_edge["generated"][0]["id"]}
    assert [definitions[definition_id]["kind"] for definition_id in joined["definition_ids"]] == ["write", "write"]
    links = [link for link in report["definition_use_links"] if link["use_state_id"] == assignment["state_id"]]
    assert [link["definition"]["id"] for link in links] == list(joined["definition_ids"])
    assert all(link["use"] == joined["access"] and not link["definite"] for link in links)
    assert all(link["definition"]["span"]["line"] == 6 for link in links)
    predicate_links = [link for link in report["definition_use_links"] if link["use_state_id"] == predicate["state_id"]]
    assert len(predicate_links) == 2 and all(link["definition"]["kind"] == "incoming" for link in predicate_links)
    assert not report["overwritten_writes"]


def test_dump_pass2_json_reports_folded_constants_and_elements():
    source = """define base = 21
define ports = { ($base + 1) }
table inet t { set ports { type inet_service; elements = $ports; }; }
"""
    completed = run_cli("-", "--dump-pass2", "--json", stdin=source)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert [item["value_text"] for item in report["constants"]] == ["21", "{ 22 }"]
    evaluated, = report["evaluated_elements"]
    assert (evaluated["expression_text"], evaluated["value_text"]) == ("$ports", "{ 22 }")
    assert evaluated["expression"]["span"]["line"] == 3
    assert not report["diagnostics"]


def test_multiple_files_emit_to_directory(tmp_path):
    second = tmp_path / "extra.nft"
    second.write_text(
        "table inet extra { chain c { meta mark 1 accept } }\n",
        encoding="utf-8",
    )
    output = tmp_path / "generated"
    completed = run_cli(str(SAMPLE), str(second), "--emit", str(output))
    assert completed.returncode == 0, completed.stderr
    assert sorted(path.name for path in output.glob("*.nft")) == [
        "extra.nft", "sample.nft"
    ]
    for path in output.glob("*.nft"):
        assert parse(path.read_text(encoding="utf-8")).tables
