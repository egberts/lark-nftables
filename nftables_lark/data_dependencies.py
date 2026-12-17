"""Identify data accesses and propagate definitions through execution states."""
from collections import defaultdict
from dataclasses import dataclass

from .ast import SourceSpan, TableKey
from .execution_states import ExecutionGraph, ExecutionState, topological_order
from .ir import IRDiagnostic, IRExpression, IRReference


@dataclass(frozen=True, slots=True)
class StorageLocation:
    kind: str
    name: str
    symbol_id: str | None = None


@dataclass(frozen=True, slots=True)
class DataAccess:
    location: StorageLocation
    span: SourceSpan
    condition: str | None = None


@dataclass(frozen=True, slots=True)
class UnmodeledEffect:
    opcode: str
    span: SourceSpan
    possible_writes: tuple[StorageLocation, ...] = ()


@dataclass(frozen=True, slots=True)
class StateAccesses:
    state_id: str
    cfg_node: str
    reads: tuple[DataAccess, ...]
    writes: tuple[DataAccess, ...]
    unmodeled_effect: UnmodeledEffect | None


@dataclass(frozen=True, slots=True)
class Definition:
    id: str
    state_id: str
    location: StorageLocation
    span: SourceSpan | None
    kind: str = "write"


@dataclass(frozen=True, slots=True)
class EntryDefinitions:
    state_id: str
    definitions: tuple[Definition, ...]


@dataclass(frozen=True, slots=True)
class TransitionTransfer:
    source: str
    target: str
    kind: str
    span: SourceSpan | None
    key: IRExpression | None
    generated: tuple[Definition, ...]
    preserved: tuple[StorageLocation, ...]
    unmodeled_effect: UnmodeledEffect | None


@dataclass(frozen=True, slots=True)
class LocationDefinitions:
    location: StorageLocation
    definition_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReadDefinitions:
    access: DataAccess
    definition_ids: tuple[str, ...]
    definite: bool


@dataclass(frozen=True, slots=True)
class StateDefinitions:
    state_id: str
    incoming: tuple[LocationDefinitions, ...]
    reads: tuple[ReadDefinitions, ...]


@dataclass(frozen=True, slots=True)
class DefinitionUse:
    definition: Definition
    use_state_id: str
    use: DataAccess
    definite: bool


@dataclass(frozen=True, slots=True)
class OverwrittenWrite:
    definition: Definition
    overwrites: tuple[Definition, ...]


@dataclass(frozen=True, slots=True)
class DataDependencyReport:
    table: TableKey
    hook: str
    order: tuple[str, ...] | None
    transition_count: int
    accesses: tuple[StateAccesses, ...]
    diagnostics: tuple[IRDiagnostic, ...]
    entry_definitions: tuple[EntryDefinitions, ...] = ()
    transitions: tuple[TransitionTransfer, ...] = ()
    definitions: tuple[Definition, ...] = ()
    reaching_definitions: tuple[StateDefinitions, ...] = ()
    definition_use_links: tuple[DefinitionUse, ...] = ()
    overwritten_writes: tuple[OverwrittenWrite, ...] = ()


_MARKS = {"meta mark", "ct mark"}
_COLLECTION_REFERENCES = {"collection", "map-reference"}
_RULE_STATE_EFFECTS = {"counter", "limit", "quota"}
_EFFECT_REFERENCES = {
    "object": "named-object",
    "flow-offload": "flowtable",
    "set-update": "collection",
    "collection-update": "collection",
    "map-reference": "collection",
}


def _selector(expression: IRExpression) -> StorageLocation:
    namespace, separator, _ = expression.text.partition(" ")
    if not separator and expression.kind == "selector":
        return StorageLocation("packet-metadata", f"meta {expression.text}")
    kind = {"meta": "packet-metadata", "ct": "connection-metadata"}.get(namespace, "selector")
    return StorageLocation(kind, expression.text)


def _object(kind: str, reference: IRReference) -> StorageLocation:
    return StorageLocation(kind, reference.name or "<unresolved>", reference.target)


def _reads(expression: IRExpression):
    operand = expression.folded or expression
    reference = operand.reference
    if reference is not None and reference.role in _COLLECTION_REFERENCES:
        yield DataAccess(_object("collection", reference), reference.span or operand.span)
    elif operand.kind == "selector":
        yield DataAccess(_selector(operand), operand.span)
    for child in operand.operands:
        yield from _reads(child)


def _state_accesses(state: ExecutionState) -> StateAccesses:
    statement = state.statement
    if statement is None:
        return StateAccesses(state.id, state.cfg_node, (), (), None)

    reads = []
    writes = []
    possible_writes = []
    assignment = statement.kind == "assignment"
    for operation in statement.operations:
        if not assignment:
            reads.extend(_reads(operation.left))
        for operand in operation.right:
            reads.extend(_reads(operand))
        if operation.lookup is not None:
            reads.extend(_reads(operation.lookup))
        if assignment:
            destination = _selector(operation.left)
            if operation.left.kind == "selector" and destination.name in _MARKS:
                condition = "lookup-hit" if operation.lookup is not None else None
                writes.append(DataAccess(destination, operation.left.span, condition))
            else:
                possible_writes.append(destination)

    for operand in statement.arguments:
        for access in _reads(operand):
            if access not in reads:
                reads.append(access)

    effect = None
    if statement.kind == "effect":
        possible_writes.extend(_object(_EFFECT_REFERENCES[ref.role], ref)
                               for ref in statement.references if ref.role in _EFFECT_REFERENCES)
        if statement.opcode in _RULE_STATE_EFFECTS and not possible_writes:
            possible_writes.append(StorageLocation("rule-state", statement.opcode, state.cfg_node))
    if possible_writes or statement.kind == "opaque" or (
        statement.kind == "effect" and statement.opcode != "log"
    ):
        effect = UnmodeledEffect(statement.opcode, statement.span, tuple(dict.fromkeys(possible_writes)))
    return StateAccesses(state.id, state.cfg_node, tuple(reads), tuple(writes), effect)


def _affected_locations(effect: UnmodeledEffect, locations: dict[StorageLocation, int]):
    if not effect.possible_writes:
        return locations
    affected = set(effect.possible_writes)
    if any(location.kind == "collection" and location.symbol_id is None for location in affected):
        affected.update(location for location in locations if location.kind == "collection")
    return (location for location in locations if location in affected)


def _propagate(accesses, entries, transfers, locations):
    outgoing = defaultdict(list)
    pending = defaultdict(lambda: defaultdict(set))
    definitions = {}
    for entry in entries:
        for definition in entry.definitions:
            definitions[definition.id] = definition
            pending[entry.state_id][definition.location].add(definition.id)
    for edge in transfers:
        outgoing[edge.source].append(edge)
        definitions.update((definition.id, definition) for definition in edge.generated)

    reaching = []
    for state_id, state in accesses.items():
        facts = pending.pop(state_id, {})
        incoming = {location: tuple(sorted(facts[location])) for location in locations if location in facts}
        reads = []
        for access in state.reads:
            ids = incoming.get(access.location, ())
            unresolved = access.location.kind == "collection" and access.location.symbol_id is None
            definite = len(ids) == 1 and definitions[ids[0]].kind != "unknown" and not unresolved
            reads.append(ReadDefinitions(access, ids, definite))
        reaching.append(StateDefinitions(
            state_id, tuple(LocationDefinitions(location, ids) for location, ids in incoming.items()), tuple(reads),
        ))

        for edge in outgoing[state_id]:
            target = pending[edge.target]
            generated = {definition.location: definition.id for definition in edge.generated}
            for location, ids in facts.items():
                if location not in generated:
                    target[location].update(ids)
            for location, definition_id in generated.items():
                target[location].add(definition_id)

            # An unmodeled effect is a possible write. Keep the prior definitions
            # and add an explicit unknown for every potentially affected location.
            if effect := edge.unmodeled_effect:
                for location in _affected_locations(effect, locations):
                    definition_id = f"{state_id}:unknown-{locations[location]}"
                    definitions.setdefault(
                        definition_id, Definition(definition_id, state_id, location, effect.span, "unknown"),
                    )
                    target[location].add(definition_id)
    return definitions, tuple(reaching)


def _find_overwritten_writes(definitions, reaching, links, transfers, locations):
    used = {link.definition.id for link in links}
    candidates = {definition_id: definition for definition_id, definition in definitions.items()
                  if definition.kind == "write" and definition_id not in used}
    if not candidates:
        return ()

    outgoing = defaultdict(list)
    for edge in transfers:
        generated = {definition.location: definition for definition in edge.generated}
        effect = edge.unmodeled_effect
        unknown = set(_affected_locations(effect, locations)) if effect is not None else set()
        outgoing[edge.source].append((generated, unknown))

    unproven = set()
    overwrites = defaultdict(dict)
    for state in reaching:
        edges = outgoing[state.state_id]
        for incoming in state.incoming:
            carried = candidates.keys() & incoming.definition_ids
            if not carried:
                continue
            # A live definition at a boundary may still be observed outside the DAG.
            if not edges:
                unproven.update(carried)
            for generated, unknown in edges:
                if incoming.location in unknown:
                    unproven.update(carried)
                elif replacement := generated.get(incoming.location):
                    for definition_id in carried:
                        overwrites[definition_id][replacement.id] = replacement

    return tuple(
        OverwrittenWrite(definition, tuple(overwrites[definition_id].values()))
        for definition_id, definition in candidates.items()
        if definition_id in overwrites and definition_id not in unproven
    )


def identify_data_accesses(graph: ExecutionGraph) -> DataDependencyReport:
    """Report accesses, edge transfers, reaching definitions, and their uses."""
    order = topological_order(graph)
    if order is None:
        return DataDependencyReport(graph.table, graph.hook, order, len(graph.transitions), (), graph.diagnostics)

    by_id = {state.id: state for state in graph.states}
    accesses = {state_id: _state_accesses(by_id[state_id]) for state_id in order}
    locations = {
        location: index for index, location in enumerate(dict.fromkeys(
            access.location for state in accesses.values() for access in (*state.reads, *state.writes)
        ), 1)
    }
    entries = tuple(
        EntryDefinitions(state_id, tuple(
            Definition(f"{state_id}:incoming-{index}", state_id, location, by_id[state_id].span, "incoming")
            for location, index in locations.items()
        ))
        for state_id in graph.entries
    )

    transfers = []
    for edge in graph.transitions:
        source = accesses[edge.source]
        generated = []
        skipped = []
        for index, write in enumerate(source.writes, 1):
            # The CFG uses fallthrough for a successful map-backed assignment.
            if write.condition is None or (write.condition == "lookup-hit" and edge.kind == "fallthrough"):
                generated.append(Definition(
                    f"{edge.source}:write-{index}", edge.source, write.location, write.span,
                ))
            else:
                skipped.append(write.location)
        replaced = {definition.location for definition in generated}
        preserved = tuple(location for location in dict.fromkeys(skipped) if location not in replaced)
        transfers.append(TransitionTransfer(
            edge.source, edge.target, edge.kind, edge.span, edge.key,
            tuple(generated), preserved, source.unmodeled_effect,
        ))
    definitions, reaching = _propagate(accesses, entries, transfers, locations)
    links = tuple(
        DefinitionUse(definitions[definition_id], state.state_id, read.access, read.definite)
        for state in reaching for read in state.reads for definition_id in read.definition_ids
    )
    return DataDependencyReport(graph.table, graph.hook, order, len(graph.transitions), tuple(accesses.values()),
                                graph.diagnostics, entries, tuple(transfers), tuple(definitions.values()), reaching,
                                links, _find_overwritten_writes(definitions, reaching, links, transfers, locations))
