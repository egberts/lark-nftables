"""Pass 5 reports control-flow behavior directly from source AST rules."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .ast import Document, RuleContext, SourceSpan, TableKey
from .constant_eval import evaluate_constant, format_constant
from .precompile import Diagnostic, _annotations, _bound_constant_values, precompile


@dataclass(frozen=True, slots=True)
class Continuation:
    kind: str
    span: SourceSpan | None = None
    policy: str | None = None


@dataclass(frozen=True, slots=True)
class ChainReport:
    table: TableKey
    name: str | None
    symbol_id: int | None
    declaration: SourceSpan | None
    entry: SourceSpan | None
    end: Continuation
    hook: str | None = None


@dataclass(frozen=True, slots=True)
class VerdictReport:
    kind: str
    span: SourceSpan
    continuation: Continuation
    target: ChainReport | None = None
    target_name: str | None = None
    key: str | None = None
    branches: tuple[VerdictReport, ...] = ()


@dataclass(frozen=True, slots=True)
class RuleReport:
    chain: ChainReport
    span: SourceSpan
    next_rule: Continuation
    verdicts: tuple[VerdictReport, ...]


@dataclass(frozen=True, slots=True)
class ControlFlow:
    chains: tuple[ChainReport, ...]
    rules: tuple[RuleReport, ...]
    diagnostics: tuple[Diagnostic, ...]


_RETURN = Continuation("saved-jump-or-base-policy")
_UNKNOWN = Continuation("pending-ruleset")
_POSITION_DEPENDENT = {"replace", "positioned-insert", "positioned-add"}
_RULE_ADDITIONS = {"add", "create", "insert"} | _POSITION_DEPENDENT
_OUTCOMES = {
    "accept": Continuation("next-base-chain"),
    "drop": Continuation("drop-packet"),
    "queue": Continuation("queue-packet"),
}


def _chain_key(rule):
    return rule.table, rule.anonymous or rule.chain


def _source_chains(document, declarations):
    ordered = defaultdict(deque)
    pending = set()
    for rule, _, _ in _annotations(document):
        if not isinstance(rule, RuleContext) or rule.span is None or rule.command not in _RULE_ADDITIONS:
            continue
        key = _chain_key(rule)
        if rule.command == "insert":
            ordered[key].appendleft(rule)
        else:
            ordered[key].append(rule)
        if rule.command in _POSITION_DEPENDENT:
            pending.add(key)

    declared = {(item.occurrence.site.table, item.occurrence.site.name): item for item in declarations
                if item.occurrence.site.kinds == ("chain",)}
    for key in declared:
        ordered.setdefault(key, deque())

    chains = {}
    for key, rules in ordered.items():
        table, name = key
        entry = rules[0].span if rules and key not in pending else None
        if name is not None and not isinstance(name, str):
            chains[key] = ChainReport(table, None, None, name.span, entry, _RETURN)
        elif (declaration := declared.get(key)) is not None:
            hooks = [hook for site in declaration.occurrences for hook in site.site.hooks]
            policy = next((site.site.policy for site in reversed(declaration.occurrences) if site.site.policy), "accept")
            hook = hooks[0].name if hooks else None
            end = Continuation("base-policy", policy=policy) if hooks else _RETURN
            chains[key] = ChainReport(table, name, declaration.symbol_id, declaration.occurrence.site.span, entry, end, hook)
        else:
            chains[key] = ChainReport(table, name, None, None, entry, _UNKNOWN)
    return ordered, pending, chains


class _Analysis:
    def __init__(self, previous, chains):
        self.chains = chains
        self.diagnostics = []
        self.references = _bound_constant_values(previous.bindings, previous.constants)
        self.transfers = {item.reference.site.chain_use: item for item in previous.bindings
                          if item.reference.site.chain_use is not None}
        self.lookups = {item.reference.site.collection_use: item for item in previous.bindings
                        if item.reference.site.collection_use is not None}
        self.map_types = defaultdict(set)
        for item in previous.datatypes:
            if item.value_types is not None:
                self.map_types[item.symbol_id].add(item.value_types)
        self.elements = defaultdict(list)
        for declaration in previous.declarations:
            if declaration.occurrence.site.kinds == ("map",):
                for occurrence in declaration.occurrences:
                    self.elements[declaration.symbol_id].extend(occurrence.site.collection_initializers)
        for binding in previous.bindings:
            site = binding.reference.site
            if (binding.declaration is not None and site.command in {"add", "create", "insert", "replace"}
                    and binding.declaration.occurrence.site.kinds == ("map",)):
                self.elements[binding.declaration.symbol_id].extend(site.collection_initializers)

    def diagnostic(self, code, message, span):
        self.diagnostics.append(Diagnostic(code, message, None, span=span))

    def fold(self, value):
        return evaluate_constant(value, self.references, lambda span, message: None)

    def transfer(self, value, chain):
        use = value.chain_use
        if use is not None and use.anonymous is not None:
            block = use.anonymous
            target = self.chains.get((chain.table, block), ChainReport(chain.table, None, None, block.span, None, _RETURN))
            return target, "<anonymous>"
        operand = self.fold(value.parts[0])
        spelling = format_constant(operand)
        span = operand.span
        binding = self.transfers.get(use)
        if binding is not None:
            span = binding.reference.site.span
        target = None
        if binding is not None and binding.status == "resolved":
            target = self.chains.get((chain.table, binding.declaration.occurrence.site.name))
        elif binding is None or binding.reference.site.name is None or binding.reference.site.table is None:
            if operand.syntax in {"identifier", "symbol_expr", "string_expr"}:
                target = self.chains.get((chain.table, spelling.strip('"')))
        if target is None or target.declaration is None:
            if binding is not None and binding.status == "pending-ruleset":
                self.diagnostic("pending-chain-target", f"Target {spelling!r} depends on ruleset state", span)
            else:
                family, table = chain.table
                self.diagnostic("unresolved-chain-target", f"No chain target {spelling!r} in {family} {table}", span)
        elif target.hook is not None:
            self.diagnostic("base-chain-target", f"Target {spelling!r} is a base chain", span)
        elif target is chain:
            self.diagnostic("recursive-chain-target", f"Transfer targets its own chain {spelling!r}", span)
        return target if target is not None and target.declaration is not None else None, spelling

    def verdict(self, kind, span, value, chain, next_rule, following=None, key=None):
        if kind in _OUTCOMES:
            return VerdictReport(kind, span, _OUTCOMES[kind], key=key)
        if kind == "continue":
            destination = Continuation("next-statement", following) if following is not None else next_rule
            return VerdictReport(kind, span, destination, key=key)
        if kind == "return":
            return VerdictReport(kind, span, chain.end, key=key)
        target, spelling = self.transfer(value, chain)
        continuation = next_rule if kind == "jump" else chain.end
        return VerdictReport(kind, span, continuation, target, spelling, key)

    def verdict_map(self, action, chain, next_rule):
        operand = self.fold(action.value)
        name = None
        literals = ()
        if operand.syntax == "set_literal":
            literals = (operand,)
        elif operand.collection_use is not None:
            name = format_constant(operand).replace("@ ", "@", 1)
            binding = self.lookups.get(operand.collection_use)
            if binding is None or binding.declaration is None:
                self.diagnostic("unresolved-verdict-map", f"No resolved verdict map for {name}", operand.span)
            else:
                symbol = binding.declaration.symbol_id
                types = self.map_types[symbol]
                if len(types) == 1 and all(kind is not None for kind in next(iter(types))) and ("verdict",) not in types:
                    self.diagnostic("invalid-verdict-map-type", f"Map {name} does not return verdicts", operand.span)
                else:
                    literals = tuple(map(self.fold, self.elements[symbol]))
        else:
            self.diagnostic("unresolved-verdict-map", "Cannot resolve this verdict map operand", operand.span)

        branches = []
        for literal in literals:
            for member in literal.members:
                value = member.value
                if value is None or value.syntax != "verdict_expr":
                    self.diagnostic("invalid-verdict-map-entry", "Verdict map entry requires a verdict",
                                    (value or member.key).span)
                    continue
                branches.append(self.verdict(
                    value.tokens[0], value.span, value, chain, next_rule,
                    action.following_statement, key=format_constant(member.key),
                ))
        return VerdictReport("vmap", action.span, next_rule, target_name=name, branches=tuple(branches))


def analyze_control_flow(document: Document) -> ControlFlow:
    """Inspect declared chain order and verdict continuations without replaying a ruleset."""
    previous = precompile(document)
    ordered, pending, chains = _source_chains(document, previous.declarations)
    analysis = _Analysis(previous, chains)
    reports = []
    for key, chain_rules in ordered.items():
        chain = chains[key]
        rules = tuple(chain_rules)
        for index, rule in enumerate(rules):
            if key in pending:
                next_rule = _UNKNOWN
                if rule.command in _POSITION_DEPENDENT:
                    analysis.diagnostic("pending-rule-order", "Rule position depends on ruleset state", rule.span)
            elif index + 1 < len(rules):
                next_rule = Continuation("next-rule", rules[index + 1].span)
            else:
                next_rule = chain.end
            verdicts = []
            for action in rule.actions:
                if action.kind == "vmap":
                    verdicts.append(analysis.verdict_map(action, chain, next_rule))
                else:
                    verdicts.append(analysis.verdict(action.kind, action.span, action.value, chain, next_rule,
                                                      action.following_statement))
                    if action.kind != "continue":
                        if action.following_statement is not None:
                            analysis.diagnostic("statement-after-verdict",
                                                f"Statement cannot run after {action.kind}", action.following_statement)
                        break
            reports.append(RuleReport(chain, rule.span, next_rule, tuple(verdicts)))
    return ControlFlow(tuple(chains.values()), tuple(reports), tuple(analysis.diagnostics))
