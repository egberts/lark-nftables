#!/usr/bin/env python3
"""Standalone command-line front end for the nftables Lark prototype.

This script is deliberately *not* an installed entry point.  It locates the
``nftables_lark`` package relative to itself and runs it in place, so a plain

    ./lark_nft tests/sample.nft --tree

works from a source checkout without ``pip install``-ing the project.

Only the third-party ``lark`` parser is required.  If the interpreter running
this script does not have ``lark``, the script re-executes itself with one of
the project virtualenvs when a suitable one is available.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path

VERSION = "0.16.7"
SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parent
REEXEC_ENV = "NFTABLES_LARK_REEXEC"

VENV_PYTHON = ROOT / ".venv" / "bin" / "python"


def _venv_has_lark(python: Path) -> bool:
    """Return True if *python* looks like a virtualenv that provides lark."""
    if not python.is_file():
        return False
    venv = python.parent.parent
    patterns = (
        "lib/python*/site-packages/lark/__init__.py",
        "Lib/site-packages/lark/__init__.py",
    )
    return any(path for pattern in patterns for path in venv.glob(pattern))


def _reexec_with_lark(argv: list[str]) -> None:
    if os.environ.get(REEXEC_ENV) == "1":
        raise RuntimeError(
            "the Python interpreter still cannot import lark; install it with "
            "'python3 -m pip install \"lark>=1.1,<2\"' or run this script with "
            ".venv/bin/python"
        )

    if _venv_has_lark(VENV_PYTHON):
        env = dict(os.environ)
        env[REEXEC_ENV] = "1"
        os.execve(str(VENV_PYTHON), [str(VENV_PYTHON), sys.argv[0], *argv], env)

    raise RuntimeError(
        "the Python interpreter cannot import lark and no project virtualenv "
        "with lark was found; install it with "
        "'python3 -m pip install \"lark>=1.1,<2\"'"
    )


def _ensure_runtime(argv: list[str]) -> None:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    try:
        import lark  # noqa: F401
    except ModuleNotFoundError:
        _reexec_with_lark(argv)


def _read_input(name: str) -> tuple[str, str]:
    if name == "-":
        return sys.stdin.read(), "<stdin>"
    path = Path(name)
    return path.read_text(encoding="utf-8"), str(path)


def _format_parse_error(exc: Exception, source: str, name: str) -> str:
    line = getattr(exc, "line", None)
    column = getattr(exc, "column", None)
    location = name if line is None else f"{name}:{line}:{column}"
    message = str(exc).rstrip()
    try:
        context = exc.get_context(source)  # type: ignore[attr-defined]
    except Exception:
        context = ""
    return f"{location}: error: {message}" + (f"\n{context}" if context else "")


def _jsonable(value):
    if dataclasses.is_dataclass(value):
        return {
            field.name: _jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
            if field.metadata.get("ast_json", True)
        }
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    return value


def _precompile_identifiers(result):
    occurrences = [site for definition in result.declarations for site in definition.occurrences]
    occurrences.extend(binding.reference for binding in result.bindings)
    return sorted(occurrences, key=lambda occurrence: occurrence.order)


def _diagnostic_json(diagnostic, *, include_locations=False):
    payload = {
        "identifier": diagnostic.occurrence.order if diagnostic.occurrence is not None else None,
        "code": diagnostic.code,
        "message": diagnostic.message,
    }
    if diagnostic.previous_declaration is not None:
        payload["previous_identifier"] = diagnostic.previous_declaration.order
        if include_locations:
            payload["previous_span"] = _jsonable(diagnostic.previous_declaration.site.span)
    if include_locations or diagnostic.span is not None:
        payload["span"] = _jsonable(diagnostic.location)
    return payload


# The legacy "flow tables" spelling lists meters in parser_bison.y.
_PASS1_LIST_KINDS = {
    "list tables": "table",
    "list chains": "chain",
    "list maps": "map",
    "list sets": "set",
    "list counters": "counter",
    "list quotas": "quota",
    "list limits": "limit",
    "list secmarks": "secmark",
    "list synproxys": "synproxy",
    "list flowtables": "flowtable",
    "list meters": "meter",
    "list flow tables": "meter",
    "list tunnels": "tunnel",
    "list ct helpers": "ct helper",
    "list ct timeout": "ct timeout",
    "list ct expectation": "ct expectation",
    "list ct counts": "ct count",
}
_TABLE_SCOPED_LISTS = {"list ct helpers", "list ct timeout", "list ct expectation"}


def _pass1_list_views(declarations):
    by_kind = {}
    resources = []
    for definition in declarations:
        site = definition.occurrence.site
        if site.role != "declare" or site.table is None:
            continue
        family, table = site.table
        kind = site.kinds[0]
        qualifier = f"{family} {table}" if kind == "table" else f"{family} {table} {site.name}"
        entry = {
            "symbol_id": definition.symbol_id,
            "kind": kind,
            "family": family,
            "table": table,
            "name": site.name,
            "named_command": f"list {kind} {qualifier}",
        }
        by_kind.setdefault(kind, []).append(entry)
        resources.append(entry)

    views = {
        command: {"entries": by_kind.get(kind, [])}
        for command, kind in _PASS1_LIST_KINDS.items()
    }
    for command in _TABLE_SCOPED_LISTS:
        views[command]["scope_syntax"] = "table FAMILY TABLE"
    views["list ruleset"] = {"entries": resources}
    views["list hooks"] = {"unavailable": "Requires live kernel hook registrations."}
    return views


def _source_inventory(program, *, tables, chains):
    listing = {}
    if tables:
        listing["tables"] = []
    if chains:
        listing["chains"] = []
    for symbol in program.symbols:
        section = f"{symbol.kind}s"
        if section not in listing or symbol.table is None:
            continue
        family, table = symbol.table
        declaration = next(iter(symbol.declarations), None)
        span = (declaration.name_span or declaration.span) if declaration else symbol.anonymous_span
        entry = {"family": family, "table": table, "symbol_id": symbol.id, "span": _jsonable(span)}
        if symbol.kind == "chain":
            hooks = list(dict.fromkeys(hook.name for site in symbol.declarations for hook in site.hooks))
            entry.update(name=symbol.name, kind="base" if hooks else "regular", hooks=hooks)
        listing[section].append(entry)
    return listing


def _print_source_inventory(listing):
    for section, entries in listing.items():
        lines = []
        for entry in entries:
            label = f"{entry['family']} {entry['table']}"
            if section == "chains":
                label += f" {entry['name'] or '<anonymous>'} [{entry['kind']}]"
                if entry["hooks"]:
                    label += f" hook {', '.join(entry['hooks'])}"
            lines.append(label)
        _print_section(section.capitalize(), lines)


def _precompile_json(source_name, declarations, identifiers, diagnostics, bindings, list_views):
    payload = {
        "source_name": source_name,
        "definitions": [
            {
                "symbol_id": definition.symbol_id,
                "identifier": definition.occurrence.order,
                "declaration_sites": [site.order for site in definition.occurrences],
            }
            for definition in declarations
        ],
        "identifiers": _jsonable(identifiers),
    }
    if list_views is not None:
        payload["list_views"] = list_views
    if bindings is not None:
        payload["bindings"] = [
            {
                "identifier": binding.reference.order,
                "status": binding.status,
                "symbol_id": binding.declaration.symbol_id if binding.declaration else None,
                "candidates": [candidate.symbol_id for candidate in binding.candidates],
            }
            for binding in bindings
        ]
    payload["diagnostics"] = [_diagnostic_json(diagnostic) for diagnostic in diagnostics]
    return payload


def _constant_json(resolution):
    return {
        **_jsonable(resolution),
        "expression_text": resolution.expression_text,
        "value_text": resolution.value_text,
    }


def _pass2_json(source_name, result):
    return {
        "source_name": source_name,
        "bindings": [
            {
                "reference": _jsonable(binding.reference),
                "status": binding.status,
                "symbol_id": binding.declaration.symbol_id if binding.declaration else None,
                "candidates": [
                    {
                        "symbol_id": candidate.symbol_id,
                        "declaration_sites": _jsonable(candidate.occurrences),
                    }
                    for candidate in binding.candidates
                ],
            }
            for binding in result.bindings
        ],
        "datatypes": _jsonable(result.datatypes),
        "constants": [_constant_json(item) for item in result.constants],
        "evaluated_elements": [_constant_json(item) for item in result.evaluated_elements],
        "diagnostics": [_diagnostic_json(item, include_locations=True) for item in result.diagnostics],
    }


def _source_location(span):
    if span is None:
        return None
    return f"{span.source_name or '<input>'}:{span.line}:{span.column}"


def _identifier_location(occurrence):
    return _source_location(occurrence.site.span)


def _identifier_text(occurrence):
    site = occurrence.site
    scope = " ".join(site.table) if site.table else site.family or "global"
    if site.kinds == ("define",) and occurrence.lexical_scope:
        scope = "lexical " + ".".join(map(str, occurrence.lexical_scope))
    name = f"handle {site.handle}" if site.handle is not None else site.name or "<unnamed>"
    kind = f" ({'/'.join(site.kinds)})" if site.kinds else ""
    form = f" ({site.declaration_form})" if site.declaration_form else ""
    source = _identifier_location(occurrence)
    location = f" at {source}" if source is not None else ""
    return f"[{occurrence.order}] {site.role}{kind} {name} [{scope}]{location}{form}"


def _binding_status_text(binding):
    status = binding.status
    if binding.declaration is not None:
        return f"{status} -> symbol {binding.declaration.symbol_id}"
    if binding.candidates:
        candidates = ", ".join(str(candidate.symbol_id) for candidate in binding.candidates)
        return f"{status} (candidate symbols {candidates})"
    return status


def _diagnostic_text(diagnostic):
    line = f"{diagnostic.code} — {diagnostic.message}"
    if diagnostic.occurrence is not None:
        line = f"[{diagnostic.occurrence.order}] {line}"
    source = _source_location(diagnostic.location)
    if source is not None:
        line += f" at {source}"
    previous = diagnostic.previous_declaration
    if previous is not None:
        earlier = _identifier_location(previous) or f"identifier [{previous.order}]"
        line += f" (first declared at {earlier})"
    return line


def _print_section(title, lines):
    print(title)
    for line in lines or ["(none)"]:
        print(f"  {line}")


def _flow_continuation(continuation):
    labels = {
        "next-rule": "next rule", "next-statement": "next statement",
        "saved-jump-or-base-policy": "saved jump continuation or entry base-chain policy",
        "next-base-chain": "advance past the current base chain",
        "drop-packet": "drop packet", "queue-packet": "queue packet",
        "pending-ruleset": "depends on ruleset state",
        "base-policy": f"apply base-chain policy {continuation.policy}",
    }
    text = labels[continuation.kind]
    return f"{text} at {_source_location(continuation.span)}" if continuation.span is not None else text


def _flow_chain(chain):
    name = chain.name or f"<anonymous at {_source_location(chain.declaration)}>"
    label = " ".join((*chain.table, name))
    return f"{label} (symbol {chain.symbol_id})" if chain.symbol_id is not None else label


def _print_flow_verdict(verdict, indent):
    key = f"key {verdict.key}: " if verdict.key is not None else ""
    target = _flow_chain(verdict.target) if verdict.target is not None else verdict.target_name
    target = f" -> {target}" if target is not None else ""
    continuation = _flow_continuation(verdict.continuation)
    prefix = {"vmap": "on miss: ", "jump": "save ", "goto": "inherit "}.get(verdict.kind, "")
    print(f"{indent}{key}{verdict.kind}{target} at {_source_location(verdict.span)} — {prefix}{continuation}")
    for branch in verdict.branches:
        _print_flow_verdict(branch, indent + "  ")


def _print_pass5(result):
    print("Chains")
    for chain in result.chains:
        hook = f" hook {chain.hook}" if chain.hook is not None else ""
        declaration = f", declared at {_source_location(chain.declaration)}" if chain.declaration else ""
        entry = f", entry at {_source_location(chain.entry)}" if chain.entry is not None else ""
        print(f"  {_flow_chain(chain)}{hook}{declaration}{entry} — on chain end: {_flow_continuation(chain.end)}")
    print("Rule continuations")
    for rule in result.rules:
        print(f"  [{_flow_chain(rule.chain)}] at {_source_location(rule.span)} "
              f"— fallthrough: {_flow_continuation(rule.next_rule)}")

        for verdict in rule.verdicts:
            _print_flow_verdict(verdict, "    ")
    _print_section("Diagnostics", [_diagnostic_text(item) for item in result.diagnostics])


def _dependency_label(subject):
    scope = " ".join(subject.table) if subject.table else "global"
    if subject.kind == "rule":
        return f"rule [{scope} {subject.chain or '<anonymous>'}] at {_source_location(subject.span)}"
    return f"{subject.kind} {subject.name or '<anonymous>'} [{scope}]"


def _dependency_diagnostics(result, labels):
    return [{
        "code": "circular-dependency",
        "message": "Circular dependency " + " -> ".join(
            labels[subject] for subject in (cycle[0].source, *(item.target for item in cycle))
        ),
        "span": _jsonable(cycle[-1].span),
        "steps": _jsonable(cycle),
    } for cycle in result.cycles]


def _print_pass6(result, labels, diagnostics):
    def dependency_text(item):
        return (f"{labels[item.source]} -> {labels[item.target]} "
                f"({item.role}) at {_source_location(item.span)}")

    _print_section("Dependencies", [dependency_text(item) for item in result.dependencies])
    print("Diagnostics")
    if not diagnostics:
        print("  (none)")
    for diagnostic, cycle in zip(diagnostics, result.cycles):
        print(f"  {diagnostic['code']} — {diagnostic['message']}")
        for item in cycle:
            print(f"    {dependency_text(item)}")


def _print_pass7(findings):
    lines = []
    for item in findings:
        scope = " ".join((*item.table, item.chain or "<anonymous>"))
        line = f"{item.code} [{scope}] — {item.message} at {_source_location(item.span)}"
        if item.related_span is not None:
            line += f" (related source at {_source_location(item.related_span)})"
        lines.append(line)
    _print_section("Ruleset findings", lines)


def _ir_expression(expression):
    text = expression.text
    if expression.reference is not None:
        reference = expression.reference
        text += f" [{reference.target or reference.status}]"
    if expression.datatype is not None:
        text += f" <{expression.datatype}>"
    if expression.folded is not None:
        text += f" = {expression.folded.text}"
    return text


def _print_pass8(program):
    print(f"Normalized IR ({len(program.symbols)} symbols, {len(program.rules)} rules, {len(program.entries)} entries)")
    print("Symbols")
    for symbol in program.symbols:
        scope = " ".join(symbol.table or ("global",))
        name = symbol.name or "<anonymous>"
        suffix = f" at {_source_location(symbol.anonymous_span)}" if symbol.anonymous_span else ""
        print(f"  {symbol.id} {symbol.kind} {name} [{scope}]{suffix}")
        for declaration in symbol.declarations:
            print(f"    {declaration.command} at {_source_location(declaration.span)}")
            for hook in declaration.hooks:
                print(f"      {hook.chain_type or 'flowtable'} hook {hook.name} priority {hook.priority}")
            if declaration.policy is not None:
                print(f"      policy {declaration.policy}")
            for datatype in declaration.datatypes:
                keys = " . ".join(value or "?" for value in datatype.keys)
                values = " . ".join(value or "?" for value in datatype.values or ())
                print(f"      {datatype.origin} {keys}" + (f" : {values}" if values else ""))
            if declaration.initializer is not None:
                print(f"      value {_ir_expression(declaration.initializer)}")
            for element in declaration.elements:
                print(f"      elements {_ir_expression(element)} at {_source_location(element.span)}")
            for option in declaration.options:
                print(f"      {' '.join(option.tokens)} at {_source_location(option.span)}")
    print("Rules")
    for rule in program.rules:
        scope = " ".join((*rule.table, rule.chain or "<anonymous>"))
        print(f"  {rule.id} {rule.command} [{scope}] at {_source_location(rule.span)}")
        for stmt in rule.statements:
            print(f"    {stmt.kind} {' '.join(stmt.tokens)} at {_source_location(stmt.span)}")
            for operation in stmt.operations:
                left = _ir_expression(operation.left)
                right = ", ".join(map(_ir_expression, operation.right))
                lookup = f" map {_ir_expression(operation.lookup)}" if operation.lookup is not None else ""
                print(f"      {left} {operation.operator} {right}{lookup}")
            for argument in stmt.arguments:
                print(f"      operand {_ir_expression(argument)} at {_source_location(argument.span)}")
            for verdict in stmt.verdicts:
                text = _ir_expression(verdict.operand) if verdict.operand else verdict.kind
                print(f"      verdict {text}")
            for reference in stmt.references:
                if reference.target is not None:
                    print(f"      {reference.role} {reference.name} -> {reference.target}")
    print("Source entries")
    for entry in program.entries:
        text = " ".join(entry.tokens) if entry.tokens else entry.command
        items = " ".join(item.id for item in entry.items)
        print(f"  {entry.index} {text} at {_source_location(entry.span)}" + (f" [{items}]" if items else ""))
        for value in entry.elements:
            print(f"    elements {_ir_expression(value)} at {_source_location(value.span)}")
    lines = []
    for item in program.diagnostics:
        line = f"{item.code} — {item.message}"
        if item.span is not None:
            line += f" at {_source_location(item.span)}"
        if item.previous_span is not None:
            line += f" (first declared at {_source_location(item.previous_span)})"
        lines.append(line)
    _print_section("Diagnostics", lines)


def _print_pass9(result):
    _print_section("Optimization opportunities", [
        f"{item.code} [{item.owner}] at {_source_location(item.span)} — {item.before} -> {item.after}"
        for item in result.opportunities
    ])


def _print_cfg(graph):
    print(f"Control-flow graph for table {' '.join(graph.table)} at hook {graph.hook}")
    print("Chains")
    for chain in graph.chains:
        attachment = f"hook {chain.hook.name}, priority {chain.hook.priority}, policy {chain.policy or 'accept'}" if chain.hook else "regular"
        print(f"  {chain.name or '<inline>'} [{chain.id}] entry {chain.entry} ({attachment})")
    print("Nodes")
    for node in graph.nodes:
        statement = node.statement
        label = " ".join(statement.tokens) if statement else node.kind
        boundary = f" [{node.boundary}]" if node.boundary else ""
        verdict = f" [{node.verdict}]" if node.verdict and not statement else ""
        location = f" at {_source_location(node.span)}" if node.span else ""
        print(f"  {node.id} {label}{verdict}{boundary}{location}")
        if statement:
            for operation in statement.operations:
                right = ", ".join(map(_ir_expression, operation.right))
                lookup = f" map {_ir_expression(operation.lookup)}" if operation.lookup else ""
                print(f"    {_ir_expression(operation.left)} {operation.operator} {right}{lookup}")
    locations = {node.id: _source_location(node.span) for node in graph.nodes}
    edge_lines = []
    for edge in graph.edges:
        details = []
        if edge.key is not None:
            details.append(f"key {(edge.key.folded or edge.key).text}")
        if edge.continuation is not None:
            action = "save" if edge.stack_action == "push" else "pop if saved"
            location = locations.get(edge.continuation)
            details.append(f"{action} {edge.continuation}" + (f" at {location}" if location else ""))
        elif edge.stack_action == "preserve":
            details.append("keep stack")
        elif edge.stack_action == "clear":
            details.append("clear stack")
        if edge.base_chain is not None:
            details.append(f"empty stack in base chain {edge.base_chain}")
        label = edge.kind + (f" [{', '.join(details)}]" if details else "")
        source_location = _source_location(edge.span)
        target_location = locations.get(edge.target)
        provenance = f" at {source_location}" if source_location else ""
        if target_location:
            provenance += f" -> {target_location}"
        edge_lines.append(f"{edge.source} --{label}--> {edge.target}{provenance}")
    _print_section("Edges", edge_lines)
    _print_graph_diagnostics(graph.diagnostics)


def _print_execution_states(graph, *, dag=False, order=None):
    title = "Execution-state DAG" if dag and order is not None else "Reachable execution states"
    print(f"{title} for table {' '.join(graph.table)} at hook {graph.hook}")
    if not graph.entries:
        print("CFG validation blocked state expansion.")
    elif dag and order is None:
        print("Cycle diagnostics prevent a topological order.")
    _print_section("Entries", list(graph.entries))
    state_lines = []
    for state in graph.states:
        stack = ", ".join(state.stack)
        verdict = f" [{state.verdict}]" if state.verdict else ""
        boundary = f" [{state.boundary}]" if state.boundary else ""
        location = f" at {_source_location(state.span)}" if state.span else ""
        provenance = ""
        if state.statement is not None:
            provenance = " | " + " ".join(state.statement.tokens)
        if state.lookup_node is not None:
            provenance = f" | lookup {state.lookup_node}"
            if state.verdict_map_arm is not None:
                arm = state.verdict_map_arm
                provenance += f" key {(arm.key.folded or arm.key).text}"
                if arm.value is not None:
                    provenance += f" verdict {arm.value.text}"
        state_lines.append(f"{state.id} {state.cfg_node} {state.kind} base {state.base_entry} "
                           f"stack [{stack}]{verdict}{boundary}{location}{provenance}")
    _print_section("States in topological order" if dag and order is not None else "States", state_lines)

    locations = {state.id: _source_location(state.span) for state in graph.states}
    transition_lines = []
    for transition in graph.transitions:
        key = transition.key
        label = transition.kind + (f" [key {(key.folded or key).text}]" if key else "")
        location = f" at {_source_location(transition.span)}" if transition.span else ""
        target = locations[transition.target]
        target_location = f" -> {target}" if target else ""
        transition_lines.append(f"{transition.source} --{label}--> {transition.target}{location}{target_location}")
    _print_section("Transitions", transition_lines)
    _print_graph_diagnostics(graph.diagnostics)


def _print_data_accesses(report):
    print(f"Data accesses for table {' '.join(report.table)} at hook {report.hook}")
    if report.order is None:
        print("Data access analysis requires a complete topological order.")
    else:
        print(f"{len(report.order)} states, {report.transition_count} transitions")

    def storage(location):
        symbol = f" [{location.symbol_id}]" if location.symbol_id else ""
        return f"{location.kind} {location.name}{symbol}"

    lines = []
    for state in report.accesses:
        for mode, accesses in (("read", state.reads), ("write", state.writes)):
            for access in accesses:
                condition = f" on {access.condition}" if access.condition else ""
                lines.append(f"{state.state_id} {mode} {storage(access.location)}{condition} "
                             f"at {_source_location(access.span)}")
        effect = state.unmodeled_effect
        if effect is not None:
            targets = ", ".join(map(storage, effect.possible_writes))
            suffix = f" (may write {targets})" if targets else ""
            lines.append(f"{state.state_id} unmodeled effect {effect.opcode}{suffix} "
                         f"at {_source_location(effect.span)}")
    _print_section("Accesses", lines)
    _print_section("Entry definitions", [
        f"{definition.id} {storage(definition.location)} at {_source_location(definition.span)}"
        for entry in report.entry_definitions for definition in entry.definitions
    ])
    transfers = []
    for edge in report.transitions:
        location = f" at {_source_location(edge.span)}" if edge.span else ""
        key = edge.key
        label = edge.kind + (f" [key {(key.folded or key).text}]" if key else "")
        transfers.append(f"{edge.source} --{label}--> {edge.target}{location}")
        for definition in edge.generated:
            transfers.append(f"  generate {definition.id} for {storage(definition.location)} "
                             f"at {_source_location(definition.span)}")
        if edge.preserved:
            transfers.append(f"  preserve prior definitions for {', '.join(map(storage, edge.preserved))}")
        if edge.unmodeled_effect:
            effect = edge.unmodeled_effect
            targets = ", ".join(map(storage, effect.possible_writes))
            suffix = f" (may write {targets})" if targets else ""
            transfers.append(f"  carry unmodeled effect {effect.opcode}{suffix} at {_source_location(effect.span)}")
        if not edge.generated and not edge.preserved and not edge.unmodeled_effect:
            transfers.append("  carry incoming definitions")
    _print_section("Transition transfers", transfers)
    definitions = {definition.id: definition for definition in report.definitions}

    def origin(definition):
        location = f" at {_source_location(definition.span)}" if definition.span else ""
        return f"{definition.id} ({definition.kind}{location})"

    reaching = []
    for state in report.reaching_definitions:
        for incoming in state.incoming:
            if len(incoming.definition_ids) > 1:
                sources = ", ".join(origin(definitions[definition_id]) for definition_id in incoming.definition_ids)
                reaching.append(f"{state.state_id} incoming {storage(incoming.location)} <- {sources}")
    _print_section("Reaching definitions at joins", reaching)
    _print_section("Definition-to-use links", [
        f"{origin(link.definition)} -> {link.use_state_id} read {storage(link.use.location)} "
        f"at {_source_location(link.use.span)} [{'definite' if link.definite else 'possible'}]"
        for link in report.definition_use_links
    ])
    _print_section("Writes overwritten before any read", [
        f"{origin(finding.definition)} for {storage(finding.definition.location)}"
        f" -> overwritten by {', '.join(map(origin, finding.overwrites))}"
        for finding in report.overwritten_writes
    ])
    _print_graph_diagnostics(report.diagnostics)


def _print_packet_spaces(report):
    def describe(facts):
        if facts.space.is_empty():
            return "empty"
        mode = "upper bound" if facts.uncertainty else "exact"
        return f"{len(facts.space.regions)} regions ({mode})"

    print(f"IPv4 packet spaces for table {' '.join(report.table)} at hook {report.hook}")
    _print_section("States", [
        f"{state.state_id} {state.cfg_node} at {_source_location(state.span) or '<synthetic>'}: "
        f"{describe(state.incoming)}" + (f" [boundary: {state.boundary}]" if state.boundary else "")
        for state in report.states
    ])
    _print_section("Transitions", [
        f"{item.transition.source} --{item.transition.kind}"
        + (f" [key {(item.transition.key.folded or item.transition.key).text}]" if item.transition.key else "")
        + f"--> {item.transition.target}: {describe(item.outgoing)}"
        for item in report.transitions
    ])
    _print_section("Findings", [
        f"{item.code} {item.rule_id} ({item.state_id}) at {_source_location(item.span)} — {item.message}"
        + (" [incoming space is an upper bound]" if item.uncertainty else "")
        for item in report.findings
    ])
    reasons = {
        (reason.code, reason.message, _source_location(reason.span), _source_location(reason.previous_span)): reason
        for item in report.transitions for reason in item.outgoing.uncertainty
    }
    _print_graph_diagnostics((*report.diagnostics, *reasons.values()))


def _print_graph_diagnostics(diagnostics):
    _print_section("Diagnostics", [
        f"{item.code} — {item.message} at {_source_location(item.span)}"
        + (f" (related source at {_source_location(item.previous_span)})" if item.previous_span else "")
        for item in diagnostics
    ])


def _datatype_text(resolution):
    site = resolution.declaration.site
    scope = " ".join(site.table) if site.table else "global"
    clause = resolution.clause
    syntax = " . ".join(" ".join(term.tokens) for term in clause.key)
    datatype = " . ".join(name or "?" for name in resolution.key_types)
    if resolution.value_types is not None:
        interval = "interval " if clause.value_interval else ""
        syntax += " : " + interval + " . ".join(" ".join(term.tokens) for term in clause.value)
        datatype += " : " + interval + " . ".join(name or "?" for name in resolution.value_types)
    origin = "declared" if clause.origin == "type" else "inferred"
    return (
        f"symbol {resolution.symbol_id} {site.kinds[0]} {site.name} [{scope}] — "
        f"{origin} {clause.origin} {syntax} -> {datatype} at {_source_location(clause.span)}"
    )


def _constant_text(resolution):
    return (
        f"symbol {resolution.symbol_id} {_identifier_text(resolution.occurrence)} — "
        f"{resolution.expression_text} -> {resolution.value_text} at {_source_location(resolution.expression.span)}"
    )


def _print_pass2(result):
    print("Bindings")
    if not result.bindings:
        print("  (none)")
    for binding in result.bindings:
        print(f"  {_identifier_text(binding.reference)} — {_binding_status_text(binding)}")
        for candidate in binding.candidates:
            for site in candidate.occurrences:
                print(f"    symbol {candidate.symbol_id} {_identifier_text(site)}")
    _print_section("Datatypes", [_datatype_text(item) for item in result.datatypes])
    _print_section("Constants", [_constant_text(item) for item in result.constants])
    _print_section("Evaluated collection elements", [_constant_text(item) for item in result.evaluated_elements])
    _print_section("Diagnostics", [_diagnostic_text(item) for item in result.diagnostics])


def _print_precompile(declarations, identifiers, diagnostics, bindings, list_views):
    sections = [
        ("Scoped definitions", [
            f"symbol {definition.symbol_id} {_identifier_text(site)}"
            for definition in declarations
            for site in definition.occurrences
        ]),
        ("Identifiers", [_identifier_text(item) for item in identifiers]),
    ]
    if list_views is not None:
        print("List views (source declarations)")
        for command, view in list_views.items():
            scope = f" {view['scope_syntax']}" if "scope_syntax" in view else ""
            print(f"  {command}{scope}")
            if "unavailable" in view:
                print(f"    {view['unavailable']}")
                continue
            for entry in view["entries"]:
                print(f"    symbol {entry['symbol_id']}  {entry['named_command']}")
            if not view["entries"]:
                print("    (none)")
    if bindings is not None:
        sections.append(("Bindings", [
            f"[{binding.reference.order}] {_binding_status_text(binding)}" for binding in bindings
        ]))
    sections.append(("Diagnostics", [_diagnostic_text(item) for item in diagnostics]))
    for title, lines in sections:
        _print_section(title, lines)


def _write_output(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Parse native nft command-file syntax in place, without installing "
            "the nftables_lark package."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  ./lark_nft tests/sample.nft --tree\n"
            "  ./lark_nft tests/sample.nft --json\n"
            "  ./lark_nft tests/sample.nft --precompile\n"
            "  ./lark_nft tests/sample.nft --dump-pass1\n"
            "  ./lark_nft tests/sample.nft --dump-pass2\n"
            "  ./lark_nft tests/sample.nft --dump-pass3\n"
            "  ./lark_nft tests/sample.nft --dump-pass4\n"
            "  ./lark_nft tests/sample.nft --dump-pass5\n"
            "  ./lark_nft tests/sample.nft --dump-pass6\n"
            "  ./lark_nft tests/sample.nft --dump-pass7\n"
            "  ./lark_nft tests/sample.nft --dump-pass8\n"
            "  ./lark_nft tests/sample.nft --dump-pass9\n"
            "  ./lark_nft tests/sample.nft --emit /tmp/generated.nft\n"
            "  ./lark_nft tests/sample.nft --check\n"
            "  cat tests/sample.nft | ./lark_nft - --tree\n"
        ),
    )
    parser.add_argument("files", nargs="*", metavar="FILE", help="input file; use '-' for stdin (default)")
    parser.add_argument("-I", "--include", "--includepath", dest="include_paths", action="append",
                        default=[], metavar="DIR", help="search DIR for relative includes in place of the working directory")
    parser.add_argument("--tree", action="store_true", help="print the Lark concrete syntax tree")
    parser.add_argument("--tokens", action="store_true", help="print the lexer token stream")
    parser.add_argument(
        "--first-tokens",
        action="store_true",
        help="classify the first token of each top-level statement (Bison state 1)",
    )
    parser.add_argument("--json", action="store_true", help="print the AST or selected report as JSON")
    parser.add_argument(
        "--precompile", action="store_true",
        help="print scoped definitions, identifiers, bindings, and diagnostics from the two AST passes",
    )
    pass_dumps = parser.add_mutually_exclusive_group()
    pass_dumps.add_argument(
        "--dump-pass1", action="store_true",
        help="stop after Pass 1 and print source list views, definitions, identifiers, and diagnostics",
    )
    pass_dumps.add_argument(
        "--dump-pass2", action="store_true",
        help="print Pass 2 bindings, datatypes, constants, and contextual diagnostics",
    )
    pass_dumps.add_argument(
        "--dump-pass3", action="store_true",
        help="print Pass 3 rule operand type diagnostics",
    )
    pass_dumps.add_argument(
        "--dump-pass4", action="store_true",
        help="print Pass 4 folded rule operands and evaluation diagnostics",
    )
    pass_dumps.add_argument(
        "--dump-pass5", action="store_true",
        help="print Pass 5 chain targets, verdict continuations, and diagnostics",
    )
    pass_dumps.add_argument(
        "--dump-pass6", action="store_true",
        help="print Pass 6 rule and object dependencies and circular references",
    )
    pass_dumps.add_argument(
        "--dump-pass7", action="store_true",
        help="print Pass 7 redundant, contradictory, and unreachable rules",
    )
    pass_dumps.add_argument(
        "--dump-pass8", action="store_true",
        help="print the normalized, source-located Pass 8 IR",
    )
    pass_dumps.add_argument(
        "--dump-pass9", action="store_true",
        help="print Pass 9 expression rewrites (with optimized IR in JSON mode)",
    )
    pass_dumps.add_argument(
        "--dump-cfg", action="store_true",
        help="print the source-located control-flow graph built from the optimized IR",
    )
    pass_dumps.add_argument(
        "--dump-states", action="store_true",
        help="print reachable CFG states, saved continuation stacks, and transitions",
    )
    pass_dumps.add_argument(
        "--dump-dag", action="store_true",
        help="print the execution-state graph in topological order when it is acyclic",
    )
    pass_dumps.add_argument(
        "--dump-dda", action="store_true",
        help="print source-located data accesses, transfers, and definition-to-use links",
    )
    pass_dumps.add_argument(
        "--dump-predicates", action="store_true",
        help="print IPv4 predicate lowering results and unsupported operands (with interval bounds in JSON)",
    )
    pass_dumps.add_argument(
        "--dump-packet-spaces", action="store_true",
        help="print IPv4 packet spaces propagated through a scoped execution DAG",
    )
    parser.add_argument("--list-tables", action="store_true", help="list declared table families and names")
    parser.add_argument("--list-chains", action="store_true", help="list regular and base chains with their hooks")
    parser.add_argument("--cfg-table", nargs=2, metavar=("FAMILY", "TABLE"), help="table scope for graph and DDA dumps")
    parser.add_argument("--cfg-hook", metavar="HOOK", help="hook scope for graph and DDA dumps")
    parser.add_argument(
        "--emit",
        nargs="?",
        const="-",
        metavar="OUTPUT",
        help="write canonical nft syntax to OUTPUT (default: stdout)",
    )
    parser.add_argument("--check", action="store_true", help="parse only; print OK on success")
    parser.add_argument("--verbose", action="store_true", help="show interpreter, package, and lark paths on stderr")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    compiler_mode = next((flag for selected, flag in (
        (args.dump_pass1, "--dump-pass1"), (args.dump_pass2, "--dump-pass2"),
        (args.dump_pass3, "--dump-pass3"),
        (args.dump_pass4, "--dump-pass4"),
        (args.dump_pass5, "--dump-pass5"),
        (args.dump_pass6, "--dump-pass6"),
        (args.dump_pass7, "--dump-pass7"),
        (args.dump_pass8, "--dump-pass8"),
        (args.dump_pass9, "--dump-pass9"),
        (args.dump_cfg, "--dump-cfg"),
        (args.dump_states, "--dump-states"),
        (args.dump_dag, "--dump-dag"),
        (args.dump_dda, "--dump-dda"),
        (args.dump_predicates, "--dump-predicates"),
        (args.dump_packet_spaces, "--dump-packet-spaces"),
        (args.precompile, "--precompile"),
    ) if selected), None)
    inventory_mode = args.list_tables or args.list_chains
    if inventory_mode:
        listing_option = "--list-tables" if args.list_tables else "--list-chains"
        if compiler_mode:
            parser.error(f"{listing_option} cannot be combined with {compiler_mode}")
        compiler_mode = listing_option
    if compiler_mode and any(
        (args.tree, args.tokens, args.first_tokens, args.check, args.emit is not None)
    ):
        parser.error(f"{compiler_mode} cannot be combined with --tree, --tokens, --first-tokens, --check, or --emit")
    graph_mode = args.dump_cfg or args.dump_states or args.dump_dag or args.dump_dda or args.dump_packet_spaces
    if graph_mode and (args.cfg_table is None or args.cfg_hook is None):
        parser.error(f"{compiler_mode} requires --cfg-table FAMILY TABLE and --cfg-hook HOOK")
    if not graph_mode and (args.cfg_table is not None or args.cfg_hook is not None):
        parser.error("--cfg-table and --cfg-hook require --dump-cfg, --dump-states, --dump-dag, --dump-dda, "
                     "or --dump-packet-spaces")
    if graph_mode and args.precompile:
        parser.error(f"{compiler_mode} cannot be combined with --precompile")

    try:
        _ensure_runtime(argv)
    except RuntimeError as exc:
        print(f"main.py: {exc}", file=sys.stderr)
        return 2

    from lark.exceptions import UnexpectedInput

    from nftables_lark import (
        IncludeError, analyze_control_flow, analyze_dependencies, analyze_ruleset, check_expressions, collect_declarations, emit,
        build_control_flow_graph, evaluate_rule_constants, lower_to_ir, optimize_ir, parse, parse_tree, precompile,
    )
    from nftables_lark.first_tokens import KIND_SEPARATOR, iter_first_tokens
    from nftables_lark.data_dependencies import identify_data_accesses
    from nftables_lark.execution_states import expand_execution_states, topological_order
    from nftables_lark.packet_predicates import lower_packet_predicates
    from nftables_lark.packet_propagation import propagate_packet_spaces
    from nftables_lark.parser import build_parser

    if args.verbose:
        import lark

        print(f"interpreter: {sys.executable}", file=sys.stderr)
        print(f"package:     {ROOT / 'nftables_lark'}", file=sys.stderr)
        print(f"lark:        {lark.__version__}", file=sys.stderr)

    inputs = args.files or ["-"]
    if len(inputs) > 1 and args.emit is not None and args.emit != "-":
        emit_dir = Path(args.emit)
        try:
            emit_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"main.py: cannot create --emit directory {args.emit}: {exc}", file=sys.stderr)
            return 2
        if not emit_dir.is_dir():
            print(f"main.py: --emit must name a directory when reading multiple files: {args.emit}", file=sys.stderr)
            return 2
    else:
        emit_dir = None

    json_results: list[dict] = []
    emitted_names: set[str] = set()
    failures = 0

    for input_name in inputs:
        try:
            source, source_name = _read_input(input_name)
        except OSError as exc:
            print(f"main.py: cannot read {input_name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        except UnicodeDecodeError as exc:
            print(f"main.py: {input_name} is not valid UTF-8: {exc}", file=sys.stderr)
            failures += 1
            continue

        try:
            if args.first_tokens:
                detected = [
                    token
                    for token in iter_first_tokens(source)
                    if token.kind != KIND_SEPARATOR
                ]
                if args.json:
                    payload = {
                        "source_name": source_name,
                        "first_tokens": [
                            {
                                "value": token.value,
                                "kind": token.kind,
                                "line": token.line,
                                "column": token.column,
                                "is_identifier": token.is_identifier,
                            }
                            for token in detected
                        ],
                    }
                    json_results.append(payload)
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    for token in detected:
                        print(
                            f"{token.line}:{token.column}\t{token.kind}\t{token.value}"
                        )
                continue

            if args.tokens:
                tokens = list(build_parser().lex(source))
                if len(inputs) > 1:
                    print(f"# file: {source_name}")
                for token in tokens:
                    print(f"{token.line}:{token.column}\t{token.type}\t{token.value!r}")
                continue

            if args.tree:
                tree = parse_tree(
                    source, source_name=source_name, resolve_includes=True,
                    include_paths=args.include_paths,
                )
                if len(inputs) > 1:
                    print(f"# file: {source_name}")
                print(tree.pretty())
                continue

            ast = parse(
                source, source_name=source_name, resolve_includes=True,
                include_paths=args.include_paths,
            )

            if inventory_mode:
                listing = _source_inventory(lower_to_ir(ast), tables=args.list_tables, chains=args.list_chains)
                if args.json:
                    json_results.append({"source_name": source_name, **listing})
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_source_inventory(listing)
            elif graph_mode:
                program = optimize_ir(lower_to_ir(ast)).program
                graph = build_control_flow_graph(program, tuple(args.cfg_table), args.cfg_hook)
                dump = graph if args.dump_cfg else expand_execution_states(graph)
                if args.dump_dda:
                    dump = identify_data_accesses(dump)
                elif args.dump_packet_spaces:
                    dump = propagate_packet_spaces(program, dump)
                order = topological_order(dump) if args.dump_dag else None
                if order is not None:
                    states = {state.id: state for state in dump.states}
                    dump = dataclasses.replace(dump, states=tuple(states[state] for state in order))
                if args.json:
                    payload = {"source_name": source_name, **_jsonable(dump)}
                    if args.dump_dag:
                        payload["order"] = _jsonable(order)
                    json_results.append(payload)
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    if args.dump_cfg:
                        _print_cfg(dump)
                    elif args.dump_dda:
                        _print_data_accesses(dump)
                    elif args.dump_packet_spaces:
                        _print_packet_spaces(dump)
                    else:
                        _print_execution_states(dump, dag=args.dump_dag, order=order)
            elif args.dump_predicates:
                predicates = lower_packet_predicates(optimize_ir(lower_to_ir(ast)).program)
                if args.json:
                    json_results.append({"source_name": source_name, "predicates": _jsonable(predicates)})
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_section("IPv4 predicates", [
                        f"{item.rule_id} at {_source_location(item.span)}: "
                        + (f"{len(item.space.regions)} matching regions" if item.space is not None else "unsupported")
                        for item in predicates
                    ])
                    _print_graph_diagnostics([item.diagnostic for item in predicates if item.diagnostic])
            elif args.dump_pass9:
                result = optimize_ir(lower_to_ir(ast))
                if args.json:
                    json_results.append({
                        "source_name": source_name, "opportunities": _jsonable(result.opportunities),
                        **_jsonable(result.program),
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass9(result)
            elif args.dump_pass8:
                program = lower_to_ir(ast)
                if args.json:
                    json_results.append({
                        "source_name": source_name,
                        "symbols": _jsonable(program.symbols),
                        "rules": _jsonable(program.rules),
                        "entries": _jsonable(program.entries),
                        "diagnostics": _jsonable(program.diagnostics),
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass8(program)
            elif args.dump_pass7:
                findings = analyze_ruleset(ast)
                if args.json:
                    json_results.append({"source_name": source_name, "findings": _jsonable(findings)})
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass7(findings)
            elif args.dump_pass6:
                result = analyze_dependencies(ast)
                labels = {item.id: _dependency_label(item) for item in result.subjects}
                diagnostics = _dependency_diagnostics(result, labels)
                if args.json:
                    json_results.append({
                        "source_name": source_name,
                        "subjects": _jsonable(result.subjects),
                        "dependencies": _jsonable(result.dependencies),
                        "diagnostics": diagnostics,
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass6(result, labels, diagnostics)
            elif args.dump_pass5:
                result = analyze_control_flow(ast)
                if args.json:
                    json_results.append({
                        "source_name": source_name,
                        "chains": _jsonable(result.chains),
                        "rules": _jsonable(result.rules),
                        "diagnostics": [_diagnostic_json(item, include_locations=True) for item in result.diagnostics],
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass5(result)
            elif args.dump_pass4:
                result = evaluate_rule_constants(ast)
                if args.json:
                    json_results.append({
                        "source_name": source_name,
                        "folded": [_constant_json(item) for item in result.folded],
                        "diagnostics": [_diagnostic_json(item, include_locations=True) for item in result.diagnostics],
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_section("Folded rule operands", [
                        f"{item.role} [{' '.join((*item.table, item.chain or '<anonymous>'))}] — "
                        f"{item.expression_text} -> {item.value_text} at {_source_location(item.expression.span)}"
                        for item in result.folded
                    ])
                    _print_section("Diagnostics", [_diagnostic_text(item) for item in result.diagnostics])
            elif args.dump_pass3:
                result = check_expressions(ast)
                if args.json:
                    json_results.append({
                        "source_name": source_name,
                        "rules": result.rules,
                        "operations": result.operations,
                        "diagnostics": [_diagnostic_json(item, include_locations=True) for item in result.diagnostics],
                    })
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    print(f"Pass 3: {result.operations} operand checks across {result.rules} rules")
                    _print_section("Diagnostics", [_diagnostic_text(item) for item in result.diagnostics])
            elif args.dump_pass2:
                result = precompile(ast)
                if args.json:
                    json_results.append(_pass2_json(source_name, result))
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_pass2(result)
            elif args.precompile or args.dump_pass1:
                if args.dump_pass1:
                    result = collect_declarations(ast)
                    identifiers, bindings = result.identifiers, None
                    list_views = _pass1_list_views(result.declarations)
                else:
                    result = precompile(ast)
                    identifiers, bindings = _precompile_identifiers(result), result.bindings
                    list_views = None
                if args.json:
                    json_results.append(_precompile_json(
                        source_name, result.declarations, identifiers, result.diagnostics, bindings, list_views,
                    ))
                else:
                    if len(inputs) > 1:
                        print(f"# file: {source_name}")
                    _print_precompile(result.declarations, identifiers, result.diagnostics, bindings, list_views)
            elif args.check:
                print(f"OK {source_name}")
            elif args.json:
                payload = _jsonable(ast)
                if isinstance(payload, dict):
                    payload.setdefault("source_name", source_name)
                json_results.append(payload)
            elif args.emit is not None:
                generated = emit(ast)
                if emit_dir is None:
                    if args.emit == "-":
                        if len(inputs) > 1:
                            print(f"# file: {source_name}")
                        sys.stdout.write(generated)
                    else:
                        _write_output(args.emit, generated)
                else:
                    stem = "stdin" if source_name == "<stdin>" else Path(source_name).stem
                    candidate = f"{stem}.nft"
                    counter = 1
                    while candidate in emitted_names:
                        candidate = f"{stem}-{counter}.nft"
                        counter += 1
                    emitted_names.add(candidate)
                    _write_output(str(emit_dir / candidate), generated)
            else:
                if len(inputs) > 1:
                    print(f"# file: {source_name}")
                print(ast)
        except IncludeError as exc:
            print(exc, file=sys.stderr)
            failures += 1
        except UnexpectedInput as exc:
            print(_format_parse_error(exc, source, source_name), file=sys.stderr)
            failures += 1
        except Exception as exc:  # keep the CLI useful for prototype bugs
            print(f"{source_name}: error: {type(exc).__name__}: {exc}", file=sys.stderr)
            failures += 1

    if args.json and json_results:
        if len(inputs) > 1:
            print(json.dumps(json_results, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(json_results[0], indent=2, ensure_ascii=False))

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
