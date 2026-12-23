# Project handoff · 2026-12-23

**Batch 90-02 is complete on the opt-in modular path.** Resume with
[90-03, create and insert commands](doc/compiler/semantic-batches.md#90-03--90_s8_top--20-actions).
The default parser and grammar files are unchanged.

**Testing cadence.** The last broader non-CLI run was 70-02. Batch 90-02
is chat 3 of 5 in this cycle.

## Batch 90-02 · 2026-12-23

The [26 add actions and one replace action](doc/compiler/semantic-batches.md#90-02--90_s8_top--27-actions)
now expose command allocations in the [modular parser](nftables_lark/modular.py).

- Add and replace entries carry a native command object type, scoped handle,
  payload and allocation span. The allocation starts at the command body.
  The existing source span and tokens retain any explicit verb.
- An add-rule handle selects a position. A replace-rule handle identifies
  the rule. Index values use Bison's one-based internal representation.
- Bare tables and chains have no payload. Braced forms retain their block
  tree, location and projected members, including empty blocks. Maps use
  CMD_OBJ_SET. Rule and object payloads share instances with the flat
  inventories. Named object configurations retain their token statements.
- `commands` preserves each source command. `effective_commands` merges
  adjacent literal element additions for the same family, table and set.
  It keeps the first command's tokens and location and combines the payload
  in order, preserving individual element spans. Variables break a group.

### Verification for 90-02

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,531 tests, including 37 [new cases](tests/test_modular_add.py).
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 80-02 · 2026-12-23

The [17 actions and forwarding production](doc/compiler/semantic-batches.md#80-02--80_s7_sets--17-actions)
complete the planned 80-series batches in the [modular parser](nftables_lark/modular.py).

- `RuleStatement.dynamic` exposes the operation (0 add, 1 update, 2 delete),
  set reference, key, optional map data and the ordered stateful tuple from
  80-01. Key and data options are independent.
- `RuleStatement.meter` records the name, unsigned 32-bit size (default zero),
  key and nested statement. The statement is shared with `inner`. Meter key
  spans include options. Dynamic set and map elements retain the key span.
- Dynamic timeouts and expiration use ordinary time specifications, so
  `never` remains specific to literal element timeouts. Repeated times use
  the final value. Duplicate comments and comments over 128 UTF-8 bytes
  produce located errors.

### Verification for 80-02

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,494 tests, including 25 [new cases](tests/test_modular_dynamic.py).
  Coverage includes both set syntaxes, bound targets, map options, meter
  size conversion and an included nested update through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 80-01 · 2026-12-23

The [15 actions and two forwarding productions](doc/compiler/semantic-batches.md#80-01--80_s7_sets--15-actions)
now expose structured statements in the [modular parser](nftables_lark/modular.py).

- `RuleStatement.chain` links the anonymous jump or goto verdict to its
  ordered rules and block location, including empty blocks. The original
  `rules` tuple remains available. Anonymous IDs start at 1 for each parse
  and are assigned before descending into nested chains. They are local
  references and cannot identify chains across parses.
- `RuleStatement.objref` exposes the native object type and reuses the bound
  statement expression for all eight reference forms, including CT timeout,
  expectation and count.
- `RuleStatement.stateful_list` holds the ordered stateful actions owned by
  a dynamic set or map statement. Repeated actions remain distinct. Reuse
  this tuple when projecting updates in 80-02.

### Verification for 80-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,469 tests, including 24 [new cases](tests/test_modular_subchains.py).
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 70-02 · 2026-12-23

The [seven actions and queue forwarding production](doc/compiler/semantic-batches.md#70-02--70_s6_misc--7-actions)
complete the planned 70-series batches in the [modular parser](nftables_lark/modular.py).

- `RuleStatement.optstrip.expr` exposes the TCP option kind selected by
  `reset tcp option`. Both the statement and expression span the entire reset.
  The expression uses the existing TCP option templates with the presence
  flag clear. Indexed SACK names normalize to kind 5. Numeric kinds above
  255 raise a located error.
- Verified the queue actions implemented with 70-01. Both syntaxes preserve
  bound range endpoints and combine flags. Repeated legacy `num` arguments
  replace the target and include the final `num` in its span. Modern targets
  keep the expression span.

### Verification for 70-02

- Added 29 regression cases across [TCP options](tests/test_modular_tcp_headers.py)
  and [queue arguments](tests/test_modular_misc.py), including an included
  anonymous chain through emission and reparsing.
- `.venv/bin/python -B -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py -k 'not test_cli_'`
  passed 2,703 tests. Seven CLI tests were deselected. Five native fidelity
  tests skipped because the runner could not find `nft`.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 70-01 · 2026-12-23

The [17 actions and two forwarding productions](doc/compiler/semantic-batches.md#70-01--70_s6_misc--17-actions)
are covered in the [modular parser](nftables_lark/modular.py).

- XT compatibility statements raise Bison's unsupported-expression diagnostic
  at the full statement. The shared SYNPROXY window scale check accepts 0–14
  for both inline statements and named objects. Inline options accumulate flags,
  narrow MSS to 16 bits and retain the last MSS and scale.
- `RuleStatement.dup` and `.fwd` reuse structured destination and device
  expressions. Forwarding records the explicit IPv4 or IPv6 family when present.
- `RuleStatement.queue` exposes the target, flags and allocation span for
  modern and legacy forms. Legacy `num` widens the target span without
  changing the original leaf. The last number wins and flags accumulate.
  This uses the queue argument, range and flag actions listed under 70-02.
  Verify those against the existing tests before adding TCP option stripping.

### Verification for 70-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,416 tests, including 34 [new cases](tests/test_modular_misc.py).
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 60-01 · 2026-12-23

The [34 actions and three forwarding productions](doc/compiler/semantic-batches.md#60-01--60_s5_nat--34-actions)
now expose NAT and TPROXY targets through the [modular parser](nftables_lark/modular.py).

- `RuleStatement.nat` records the native type (0 SNAT, 1 DNAT, 2 masquerade,
  3 redirect), family, address, protocol or port expression, range flags and
  type flags. Its span covers the allocating keyword. The enclosing statement
  retains the full location.
- `RuleStatement.tproxy` exposes the address and port separately and retains
  the full statement span. Both projections reuse `statement_values` and
  preserve an unspecified family (0) unless given IP (2) or IP6 (10).
- Comma-separated flags combine with bitwise OR. A subsequent flag group
  replaces the previous mask, including NETMAP on a prefix. The prefix type
  flag remains set. Address-port concatenation sets the concat flag. The
  interval productions assign the address without setting a type flag.

### Verification for 60-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,382 tests, including 40 [new cases](tests/test_modular_nat.py).
  These cover all target forms, flag combinations, invalid syntax, a map
  containing a colon and an included anonymous chain through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 50-07 · 2026-12-23

The [four actions and extension-header forwarding production](doc/compiler/semantic-batches.md#50-07--50_s4_expr--4-actions)
complete the planned 50-series batches in the [modular parser](nftables_lark/modular.py).

- GRETAP sets `inner_desc` to `proto_gretap` and preserves the inner
  expression and its source span for both Ethernet and IP payloads.
- Header `typeof` selectors reuse projected headers, including tunnel fields
  and inner options. GRE version, flags and protocol reuse the 50-06 field
  templates. Direct GRE fields have no inner descriptor.
- All eight extension-header alternatives forward the original typed leaf.

### Verification for 50-07

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,342 tests, including 22 [new cases](tests/test_modular_gretap.py).
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 50-06 · 2026-12-23

The [18 actions and three forwarding productions](doc/compiler/semantic-batches.md#50-06--50_s4_expr--18-actions)
now project structured values in the [modular parser](nftables_lark/modular.py).

- `ModularResult.hashes` lists Jenkins and symmetric hashes in source order.
  Jenkins inputs retain their expression trees. An explicit zero seed remains
  distinct from an omitted seed. Modulus, seed and offset narrow to 32 bits
  after unsigned 64-bit validation.
- Statement lists preserve order, duplicates and comma spans. `RuleStatement.ct`
  records direction and distinguishes helper object references from CT writes.
  `RuleStatement.payload` pairs the assignment target and value and distinguishes
  extension-header writes from ordinary payload writes.
- VXLAN and Geneve inner expressions include the tunnel keyword in the
  structured span. GRE keeps the inner span. The flat expression inventory
  preserves leaf locations. Direct GRE field templates are already wired
  for the GRE header action, so reuse them when checking 50-07.

### Verification for 50-06

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,320 tests, including 29 [new cases](tests/test_modular_hash_writes.py).
  Earlier match and statement tests now assert structured hashes and lists.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 50-05 · 2026-12-23

The [34 actions and one forwarding production](doc/compiler/semantic-batches.md#50-05--50_s4_expr--34-actions)
now have coverage in the [modular parser](nftables_lark/modular.py).

- Twelve bare protocol names yield 8-bit host-order `inet_proto` constants.
  `redirect` yields ICMP type 5. Quoted names remain symbols. The same
  projected leaves appear in statement expressions and structured RHS values.
- Existing folds handle XOR, OR, grouping, concatenation and all seven
  comparison operators. Regression cases check precedence and source spans.
- `RuleStatement.meta` exposes assignments, notrack and both flow-offload
  spellings. Qualified secmark assignments use a metadata write for a direct
  CT expression and an `NFT_OBJECT_SECMARK` reference otherwise. The original
  `meta_key` and `statement_values` remain available.
- The broader run caught six rate formatting failures from 50-04. The
  [emitter](nftables_lark/emitter.py) again joins byte-rate units such as
  `kbytes/second` while preserving spaces around symbolic mask separators.

### Verification for 50-05

- All 34 [new regression cases](tests/test_modular_rhs_meta.py) passed.
- `.venv/bin/python -B -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py -k 'not test_cli_'`
  passed 2,549 tests after the emitter fix. Seven CLI tests were deselected.
  Five native fidelity tests skipped because the runner could not find `nft`.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output identical
  to the [syntax baseline](reports/modular-batches.txt), 27 accepted and 60 rejected.

## Batch 50-04 · 2026-12-23

The [24 actions and forwarding productions](doc/compiler/semantic-batches.md#50-04--50_s4_expr--24-actions)
cover element options and relational expressions in the [modular parser](nftables_lark/modular.py).

- Set elements and verdict-map entries expose timeout and expiration in
  milliseconds, comment text and its source span. They retain raw options
  and stateful statements in source order. Only element timeouts accept
  `never` (UINT64_MAX). Duplicate and oversized comments raise located errors.
- All eight relational forms preserve expression locations. Ordinary comma
  lists keep their items and separators. Masked comparisons fold lists
  with bitwise OR and apply the mask to the left operand with bitwise AND.
- The [shared emitter](nftables_lark/emitter.py) keeps symbolic masks such
  as `syn / syn,ack` separated so reparsing cannot absorb the slash into a name.

### Verification for 50-04

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,257 tests, including 34 [new cases](tests/test_modular_element_options.py)
  and an updated [mask assertion](tests/test_modular_matches.py).
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output byte-for-byte
  identical to the [syntax baseline](reports/modular-batches.txt), with 27 accepted
  and 60 rejected.

## Batch 50-03 · 2026-12-23

The [13 actions and three forwarding productions](doc/compiler/semantic-batches.md#50-03--50_s4_expr--13-actions)
now expose ordinary set literals and mapping elements through the
[modular parser](nftables_lark/modular.py).

- `ModularResult.set_expressions` lists typed literals in source order,
  including nested sets. `initializer_values` exposes structured definition
  values. The original `set_blocks` and variable initializer trees remain
  available. Definitions and element commands now validate prefix lengths
  even outside rules.
- `SetExpression.elements` preserves order, duplicates, wildcard keys and
  nested sets. A trailing comma adds no element. A `MappingExpression`
  pairs a key and value inside an element, preserving the location before
  the colon. A `MapExpression` represents a lookup against a literal or reference.
- The expression projection reuses concatenation, prefix and range handling
  from 50-01 and 50-02. Stateful statements before and after element options
  stay attached in source order. Options retain their syntax trees until 50-04.

### Verification for 50-03

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,223 tests, including 24 [new set cases](tests/test_modular_sets.py).
  Coverage includes mapped verdicts, symbolic and computed ranges, nested
  sets, numeric overflow, invalid syntax, and an included anonymous chain
  through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 50-02 · 2026-12-23

The [27 actions and two forwarding productions](doc/compiler/semantic-batches.md#50-02--50_s4_expr--27-actions)
use the [modular expression projection](nftables_lark/modular.py).

- Assignment roots in `RuleStatement.statement_values` preserve direct
  values, maps, prefixes and ranges. Prefix lengths are validated as
  unsigned 64-bit numbers before narrowing to 32 bits. A statement range
  always retains its two endpoints as a regular range.
- `RuleStatement.match` exposes both operands, the comparison operator,
  its optional source span and the full match span. Selectors, grouped
  primaries, shifts and bitwise operators reuse the existing leaf objects.
  A describe command exposes its root through `ModularCommand.expression`.
- Match operands share prefix and range handling with the upcoming 50-03
  batch. Two symbolic endpoints select `SymbolRangeExpression` on the
  right-hand side. Hashes, set literals, statement lists and masked lists
  retain their syntax trees pending their dedicated actions.

### Verification for 50-02

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,199 tests, including 49 [new cases](tests/test_modular_matches.py).
  They cover all selector families, precedence, bound maps, numeric
  boundaries, invalid syntax and an included anonymous chain through
  emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 50-01 · 2026-12-23

The [26 actions and two forwarding productions](doc/compiler/semantic-batches.md#50-01--50_s4_expr--26-actions)
now expose structured [modular expressions](nftables_lark/modular.py)
alongside the existing flat expressions and emitter tokens.

- For a verdict map, `stmt.verdict.key` is the lookup expression.
  `stmt.verdict.mappings` is a named or bound reference, or a
  `VerdictMapSet` spanning the braces. Its ordered entries retain keys,
  verdicts, element tokens, spans and attached stateful statements.
  The entry span follows Bison's set element location before the colon.
- `stmt.statement_values` holds the roots of statement expressions.
  Operators preserve precedence, associativity and operator spans.
  Concatenations retain ordered parts, dot spans and Bison's expanded
  locations for the third and subsequent parts. Forwarded leaves reuse
  the objects in `stmt.expressions`.
- A `MapExpression` exposes the forwarded set operand for ordinary
  assignment maps. Review this wrapper in 50-02. Hashes, ordinary set
  literals and other pending productions retain their Lark subtrees
  until their dedicated batches.

### Verification for 50-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,150 tests, including 38 [new cases](tests/test_modular_statement_values.py).
  Coverage includes operator aliases, grouping, concatenations, named
  and inline maps, wildcard entries, invalid syntax and an included
  anonymous chain through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 40-01 · 2026-12-23

The [31 reporting actions](doc/compiler/semantic-batches.md#40-01--40_s3_report--31-actions)
now populate [RuleStatement.log and RuleStatement.reject](nftables_lark/modular.py).

- Logging distinguishes explicitly supplied options from packet-detail
  flags. Repeated options keep the last value. Detail flags accumulate
  by bitwise OR. All nine levels, 16-bit group and queue threshold, and
  32-bit snapshot length follow the native statement fields.
- Prefix expansion uses scalar definitions and aliases visible at the
  statement. Dollar signs before digits stay literal. Unknown identifiers
  report the prefix span. Compound initializers are unsupported as prefix
  substitutions. Original tokens remain available to the emitter.
- Bare reject retains the unspecified type and code. TCP reset, ICMP,
  ICMPv6 and ICMPX retain their respective types and families. Numeric
  and symbolic codes share an eight-bit typed expression with the
  enclosing statement while preserving the original operand.

### Verification for 40-01

- `.venv/bin/python -B -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py -k 'not test_cli_'`
  passed 2,370 tests including 49 [new reporting cases](tests/test_modular_reporting.py).
  Seven additional CLI tests were deselected. Five native fidelity tests
  skipped because the runner could not find the `nft` executable.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 30-02 · 2026-12-22

All [11 rate, burst and time-unit actions](doc/parser_bison.y#L3740)
now populate [LimitStatement](nftables_lark/modular.py) for inline limits
and named limit configurations. The rate is a packet count or byte count
per interval. The unit is the interval in seconds, from 1 through 604800.
The type distinguishes packet and byte limits. Inversion flags and both
byte scales remain available.

- Packet bursts default to five. Inline limits reject explicit zero at
  the full burst clause before narrowing to 32 bits. Named configurations
  follow Bison's separate `limit_config` action and accept zero.
- Byte bursts default to zero. The rate and burst use independent binary
  multipliers. Products follow unsigned 64-bit arithmetic and the final
  burst field stores the low 32 bits.

### Verification for 30-02

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,063 tests, including 28 [new limit cases](tests/test_modular_limits.py).
  These cover all five intervals, default and explicit bursts, numeric
  boundaries, diagnostics, named objects and an included meter inside
  an anonymous chain through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 30-01 · 2026-12-22

The [15 explicit actions and five forwarding productions](doc/compiler/semantic-batches.md#30-01--30_s2_stateful--15-actions)
now project [typed stateful values](nftables_lark/modular.py).
`RuleStatement.stateful` points to the same value exposed in source order
by `ModularResult.stateful`. The latter also includes quota and limit
configurations in named objects. Object references remain distinct.

- Counters start at zero. Repeated packet and byte assignments independently
  keep the final value. Connection counts narrow to 32 bits.
- `time_specs` records milliseconds and source spans for shared durations,
  including set timeouts and garbage collection intervals. Explicit zero
  sets the last-used flag. Bare `last` and `last used never` leave it clear.
- Quotas scale total and used bytes independently with unsigned 64-bit
  arithmetic. Omitted usage defaults to zero. Only `over` inverts a quota
  or rate limit. Limit byte scales are available now. Batch 30-02 still
  owns rate and burst calculations, defaults and time units.

### Verification for 30-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 1,035 tests, including 43 [new cases](tests/test_modular_stateful.py).
  Coverage includes malformed durations, overflow and source spans,
  named configurations, meter ownership and an included anonymous chain
  through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [existing baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 20-01 · 2026-12-22

Both [verdict_stmt actions](doc/parser_bison.y#L3398) now populate
[RuleStatement.verdict](nftables_lark/modular.py). Direct verdicts reuse
the projected `Verdict` and its bound jump or goto target. Other statement
kinds leave the field unset, including anonymous chain wrappers.

The [numbered verdict grammar](nftables_lark/grammar/20_s1_verdict.lark)
now reaches the existing `verdict_map_stmt` alternative. A `vmap` is one
statement. Its `VerdictMapExpression` retains the key and mapping tokens,
their individual spans and the whole expression span. Projected selectors,
references and member verdicts remain available in statement order.
[Batch 50-01](doc/compiler/semantic-batches.md#50-01--50_s4_expr--26-actions)
still owns construction of the map, set and individual mapping expressions.

### Verification for 20-01

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 992 tests, including 21 [new cases](tests/test_modular_verdict_statements.py).
  They cover direct verdicts, inline and named maps, concatenated keys,
  variable bindings, malformed input, meters and an included anonymous
  chain through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with 27 accepted
  and 60 rejected. Only the [map_literal diagnostic](reports/modular-batches.txt)
  changed. The parser now consumes the map and reaches the chain's closing
  brace at column 55, where the fixture lacks a rule separator.

## Batch 16-13 · 2026-12-22

The [28 Bison actions](doc/compiler/semantic-batches.md#16-13--16_expr_selectors--28-actions)
are covered by the [modular projection](nftables_lark/modular.py) and
[extension header regressions](tests/test_modular_extension_headers.py).
`ExtensionHeaderExpression` extends `HeaderExpression` with the IPv6
next-header number (`raw_type`) and presence flags.

- RT2 retains its 128-bit address at bit 64. Segment routing (`srh`)
  adds last-entry, flags, tag and two SID templates. RT0 and SRH share
  Bison's index arithmetic and the allocator's unsigned byte conversion.
  `srh sid[0]` selects the tag. Unpopulated slots produce a semantic
  error at the numeric token.
- Fragment offset, reserved2 and more-fragments occupy 13, 2 and 1 bits
  starting at bits 16, 29 and 31. Destination options and mobility headers
  retain native widths and datatypes, including `mh_type`.
- `exthdr hbh`, `rt`, `frag`, `dst` and `mh` use each descriptor's
  next-header field with the presence flag. Their `typeof` result is a
  one-bit Boolean. Ordinary next-header fields remain eight-bit `inet_proto`.

### Verification for 16-13

- `.venv/bin/python -B -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 971 tests, including 41 new cases covering fields, presence,
  invalid neighbors, source spans, concatenated types and an included
  anonymous chain through emission and reparsing.
- `.venv/bin/python -B tools/batch_grammar.py` returned 1 with output
  identical to the [syntax baseline](reports/modular-batches.txt).
  The same 27 cases were accepted and 60 rejected.

## Batch 16-12 · 2026-12-22

The [32 Bison actions](doc/compiler/semantic-batches.md#16-12--16_expr_selectors--32-actions)
use the [modular selector projection](nftables_lark/modular.py). The 12
SCTP chunk allocations, two SCTP expression alternatives and four SCTP
header fields reuse the templates implemented in 16-11. Existing
[SCTP regressions](tests/test_modular_sctp_chunks.py) cover those alternatives.

- `th sport` and `th dport` have raw 16-bit `inet_service` fields at bit
  offsets 0 and 16. IPv6 hop-by-hop and routing headers expose protocol,
  length, type and segments-left fields with their descriptor widths.
- `rt0 addr[1]` and `addr[2]` select IPv6 addresses at bits 64 and 192.
  Bison's index arithmetic and the allocator's unsigned byte conversion
  make index 0 select the reserved byte at bit 32. Unpopulated template
  slots raise a semantic error at the index. `rt2 addr` uses bit 64.
  Its field enum remains in the 16-13 inventory.
- The [new regressions](tests/test_modular_routing_headers.py) exercise
  type inference, spans, invalid selectors, mixed SCTP rules, included
  anonymous chains and an emit/reparse round trip.

### First-level diagram and parser reports

The approved [first-level DOT](doc/nftables-tokens-first-level.dot)
reconstructs the [original PNG](doc/nftables-tokens-first-level.png).
Graphviz rendered 53 nodes and 52 edges at 1933 × 1604 locally.
The current grammar includes `tunnel` while the historical diagram omits it.

The [dispatch regression](tests/test_first_tokens.py) now generates temporary
Bison XML directly from `doc/parser_bison.y`. It checks token groups and
identifier lookaheads without a stored automaton or FIRST reports. The
focused non-CLI run passed 77 tests with two CLI cases deselected.

Retained the grammar comparison, coverage matrix, nft fidelity and semantic
planning tools. Verified that `tools/coverage_matrix.py` still generates
Markdown, CSV and JSON with 1,153 rows in a separate output directory.
The checked-in coverage reports are unchanged.

### Verification for 16-12

- `.venv/bin/python -B -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py -k 'not test_cli_'`
  passed 2,188 tests, including 22 new selector cases. Seven additional
  CLI cases were deselected. Five fidelity checks skipped because the
  runner could not find the `nft` executable.

## Batch 16-09 review · 2026-12-22

The existing modular TCP implementation remains in place. All 89 TCP
regressions passed, including new checks for kind 255, the 512-bit limit
and error spans at lengths 0 and 513. Fixed the numeric kind assertion
so the raw 256 case checks the actual error span.

## Batch 16-11 · 2026-12-22

The [modular parser](nftables_lark/modular.py) now implements the SCTP chunk
type and field enum actions and exposes their results through
`SctpChunkExpression`. To make those actions observable on the modular path,
SCTP header fields also project as `HeaderExpression` (`proto_sctp`) and all
SCTP chunk selector templates allocate as `SctpChunkExpression`. Those
selector allocations are consumer support for this batch; the formal
`sctp_hdr_expr` and `sctp_chunk_alloc` productions remain in the 16-12
inventory.

```python
from nftables_lark import parse_modular

result = parse_modular(
    "map inet t m { typeof sctp chunk data : sctp chunk init flags; }")
presence, flags = result.expressions
assert (presence.type, presence.field, presence.flags) == (
    0, "SCTP_CHUNK_COMMON_TYPE", 1)
assert (flags.type, flags.offset, flags.bits) == (
    1, 8, 8)
assert result.declarations[0].value.key[0].datatype == "boolean"
```

### Action inventory

The [five productions and 34 explicit actions](doc/compiler/semantic-batches.md#16-11--16_expr_selectors--34-actions)
are covered by the [SCTP chunk regressions](tests/test_modular_sctp_chunks.py).
`_SCTP_CHUNK_TYPES`, the four field-index tables, and the chunk template
tables supply wire type values, field indices, offsets, widths and template
keys. No grammar, corpus or default parser files changed.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `sctp_chunk_type` 1–18 | All wire chunk types from DATA (0) through ASCONF (193) parse bare as presence selectors with `flags=1` and the common `type` template at offset 0, 8 bits. |
| `sctp_chunk_common_field` 1–3 | Type, flags and length map to common template indices 0–2 at bits 0/8/16 with widths 8/8/16; explicit fields clear the presence flag. |
| `sctp_chunk_data_field` 1–4 | Data chunk fields: TSN 32 bits at 32, stream 16 at 64, SSN 16 at 80, PPID 32 at 96. |
| `sctp_chunk_init_field` 1–5 | Both INIT and INIT-ACK share init tag 32/32, a-rwnd 32/64, outbound streams 16/96, inbound streams 16/112 and initial TSN 32/128. |
| `sctp_chunk_sack_field` 1–4 | SACK fields: cumulative TSN ack 32/32, a-rwnd 32/64, gap ack blocks 16/96 and duplicate TSNs 16/112. |

`SctpChunkExpression` also covers common-only chunks and the special
SHUTDOWN, ECNE, CWR, ASCONF-ACK, FORWARD-TSN and ASCONF fields at offset 32,
32 bits. All template fields use `integer` with big-endian byte order; the
four SCTP header fields are service ports at bits 0/16 plus vtag 32/32 and
checksum 32/64.

### Verification for 16-11

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 905 tests including 83 [new SCTP cases](tests/test_modular_sctp_chunks.py).
  Coverage includes every enum spelling, common-only and special chunks,
  header fields, invalid syntax neighbors, inner tunnel selectors, `typeof`
  presence (`boolean`, 1 bit), statement ownership, included-file locations
  and an emission round trip.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt): 27 accepted, 60 rejected.
- No host rules were applied. Per the testing cadence this was focused
  modular verification; the next broader run falls on 16-13.

21 of 54 semantic batches are complete.

## Batch 16-10 · 2026-12-22

The [modular parser](nftables_lark/modular.py) now returns
`DccpOptionExpression` for DCCP option presence selectors and projects
all three DCCP header fields as `HeaderExpression`. The TCP option
helper productions are implemented through `TcpOptionExpression` and
the shared option tables. Callers unpacking `expressions` by position
should expect the selector before its comparison value or `exists`
boolean.

```python
from nftables_lark import parse_modular

result = parse_modular(
    "map inet t m { typeof dccp type : dccp option 255; }")
header, option = result.expressions
assert (header.key, header.offset, header.bits, header.datatype) == (
    "DCCPHDR_TYPE", 67, 4, "dccp_pkttype")
assert (option.type, option.kind, option.flags) == (255, 128, 1)
assert result.declarations[0].value.value[0].datatype == "boolean"
```

### Action inventory

The [eight productions and 24 explicit actions](doc/compiler/semantic-batches.md#16-10--16_expr_selectors--24-actions)
are covered by the [TCP option regressions](tests/test_modular_tcp_headers.py)
and [DCCP regressions](tests/test_modular_dccp_headers.py). No grammar,
corpus or default parser files changed.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `tcp_hdr_option_type` 1–12 | All named kinds, numeric kinds in decimal and hexadecimal, and the 8-bit upper limit reported at the number token. |
| `tcpopt_field_sack` 1–2 and `tcpopt_field_maxseg` 1 / `tcpopt_field_mptcp` 1 | Left/right SACK pairs, including SACK1–3 shifted pairs, plus maximum-segment size and MPTCP subtype. |
| `tcpopt_field_window` 1 and `tcpopt_field_tsopt` 1–2 | Window count and both timestamp fields. `tcp_hdr_option_kind_and_field` also supports the shared `length` field and rejects EOL/NOP length templates. |
| `dccp_hdr_expr` 1 and `dccp_hdr_field` 1–3 | Service ports use `inet_service`; the 4-bit type field sits at bit 67 and uses `dccp_pkttype`. |
| `dccp_hdr_expr` 2 | Numeric option types fold into native descriptor kinds: 3–31 to 3, 45–127 to 45, and 128–255 to 128. Values above 255 fail with `value too large` at `dccp`; all descriptors share the `DCCPOPT_FIELD_TYPE` template. |

### Verification for 16-10

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 822 tests including 36 [new DCCP cases](tests/test_modular_dccp_headers.py).
  Coverage includes descriptor-range folding, numeric spellings and errors,
  nested tunnel headers, included-file locations, `typeof` presence
  (`boolean`, 1 bit) and an emission round trip.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt): 27 accepted, 60 rejected.
- No host rules were applied. Per the testing cadence this was focused
  modular verification; the next broader run falls on 16-13.

20 of 54 semantic batches are complete.

## Batch 16-09 · 2026-12-22

The [modular parser](nftables_lark/modular.py) now returns `HeaderExpression`
for all ten TCP header fields and `TcpOptionExpression` for TCP option
presence, kind-and-field and raw `@type,offset,length` selectors. Inner
Ethernet, VLAN, ARP and IPv4/TCP selectors remain relative to their own
header through GRE, GRETAP, VXLAN and GENEVE nesting.

```python
from nftables_lark import parse_modular

option, = parse_modular("describe tcp option sack2 right").expressions
assert (option.kind, option.field, option.offset, option.bits) == (
    5, "TCPOPT_SACK_RIGHT2", 176, 32)
raw, = parse_modular("describe tcp option @ 2 , 16 , 16").expressions
assert (raw.field, raw.offset, raw.bits) == (
    "TCPOPT_MAXSEG_SIZE", 16, 16)
assert raw.is_raw
```

### Action inventory

The [five productions and 25 explicit actions](doc/compiler/semantic-batches.md#16-09--16_expr_selectors--25-actions)
are covered by the [TCP header regressions](tests/test_modular_tcp_headers.py).
`_HEADER_PROTOCOLS`, `_HEADER_FIELDS`, `_TCP_OPTION_KINDS`,
`_TCP_OPTION_FIELD_INDEX` and `_TCP_OPTION_DESCRIPTORS` supply protocol
identity, offsets, widths, datatypes and template keys. The existing
scanner closes the TCP scope; no grammar, corpus or default parser files
changed.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `tcp_hdr_expr` 1 and `tcp_hdr_field` 1–10 | Ports are 16-bit `inet_service`; sequence/acknowledgement are 32-bit; doff and reserved are 4-bit; flags are 8-bit `tcp_flag`; window/checksum/urgent pointer are 16-bit integers. |
| `tcp_hdr_expr` 2 and `tcp_hdr_option_type` 1–12 | Presence resolves the kind field at offset 0 with `flags=1`; ECHO and TIMESTAMP share kind 8. Numeric kinds above 255 fail at the number token. |
| `tcp_hdr_expr` 3, `tcp_hdr_option_kind_and_field` 1–6 and `tcp_hdr_option_sack` 1–5 | Kind-and-field maps maximum segment, SACK pairs, window count, timestamp values and MPTCP subtype; SACK1–3 select later pairs through 240/256 bits. EOL/NOP length requests report `Could not find a tcp option template` at `tcp`. |
| `tcp_hdr_expr` 4 | Raw options share `payload_raw_len` validation and 512-bit limit, narrow offsets to 32 bits and raw types to 8 bits after SACK normalization, then match descriptor templates by offset and length. |
| `inner_eth_expr` — | Verified inner Ethernet/VLAN/ARP and TCP fields/options under GRETAP, GRE, VXLAN and GENEVE. |

### Verification for 16-09

- Focused modular suite at completion passed 786 tests including 86
  [new TCP cases](tests/test_modular_tcp_headers.py). Coverage includes
  all option kinds and fields, raw template matching and unmatched slices,
  sub-byte widths, invalid syntax neighbors, `typeof`, inner headers,
  included-file locations and an emission round trip.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt) (27 accepted, 60 rejected).
- No host rules were applied. Per the testing cadence this was focused
  modular verification rather than the broader suite.

19 of 54 semantic batches are complete.

## Batch 16-08 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now returns `HeaderExpression`
for all 18 AH, ESP, IPComp, UDP and UDP-Lite fields. Callers unpacking
`expressions` by position should expect the selector before its value.
Header-relative bit offsets, field widths and source spans are preserved.
UDP-Lite uses the UDP field keys but retains its own protocol and spelling.

```python
from nftables_lark import parse_modular

result = parse_modular("map inet t m { typeof udp length : udplite csumcov; }")
length, coverage = result.expressions
assert length.key == coverage.key == "UDPHDR_LENGTH"
assert (length.protocol, coverage.protocol) == ("proto_udp", "proto_udplite")
assert result.declarations[0].value.value[0].spelling == "udplite csumcov"
```

### Action inventory

The [11 productions and 33 explicit actions](doc/compiler/semantic-batches.md#16-08--16_expr_selectors--33-actions)
use `_Actions.header` and `typeof_atom` with the protocol, field and
datatype tables in the modular parser. The existing scanner closes the
keyword scopes. No grammar, corpus or default parser files changed.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `icmp6_hdr_field` 1–10 | Reverified the [16-07 field mappings](tests/test_modular_control_headers.py) and tested ICMPv6, AH and ESP sequence fields in adjacent statements. |
| `auth_hdr_expr` 1 and `auth_hdr_field` 1–5 | Next header, header length, reserved, SPI and sequence. The reserved field is a 16-bit integer. |
| `esp_hdr_expr` 1 and `esp_hdr_field` 1–2 | Both 32-bit fields use ESP-specific offsets and keys. |
| `comp_hdr_expr` 1 and `comp_hdr_field` 1–3 | Next header, 8-bit flags bitmask and 16-bit CPI. |
| `udp_hdr_expr` 1 and `udp_hdr_field` 1–4 | Service ports, length and checksum, including an assignment in an anonymous chain. |
| `udplite_hdr_expr` 1 and `udplite_hdr_field` 1–4 | Service ports, checksum coverage and checksum. Coverage occupies the length slot at bit 32. |

### Verification for 16-08

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 700 tests including 31 [new cases](tests/test_modular_transport_headers.py).
  Coverage includes invalid field names, collection types, GRE inner
  headers, included-file locations and an emission round trip.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,964 tests including the modular cases. Five local fidelity checks
  skipped because the runner could not find `nft`. This run finished before
  the testing cadence changed.
- An isolated `nft --check` run with 28 `describe` commands confirmed
  the native datatypes and widths of all 18 new fields and the 10 existing
  ICMPv6 fields. No host rules were applied.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60 inputs
  still fail syntax parsing.

18 of 54 semantic batches are complete.

## Batch 16-07 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now projects ICMP, IGMP,
IPv6 and ICMPv6 selectors as `HeaderExpression`. Callers unpacking the
result or statement `expressions` tuple should expect these selectors before
their comparison values. Offsets and widths are in bits relative to the
selected header. The same metadata is available in `typeof` declarations.

```python
from nftables_lark import parse_modular

result = parse_modular("rule ip6 t c ip6 hoplimit 64 icmpv6 type echo-request accept")
hop, limit, kind, name, verdict = result.expressions
assert (hop.offset, hop.bits, limit.value) == (56, 8, "64")
assert (kind.datatype, name.value, verdict.name) == ("icmpv6_type", "echo-request", "accept")
```

### Action inventory

The [nine productions and 33 explicit actions](doc/compiler/semantic-batches.md#16-07--16_expr_selectors--33-actions)
are covered by the [control header regressions](tests/test_modular_control_headers.py).
`_Actions.header` uses `_HEADER_PROTOCOLS` and `_HEADER_FIELDS` for field
identity and layout. `_HEADER_DATATYPES` supplies native types for keys the
legacy resolver handles differently, including `icmp_code` and `icmpv6_code`.
The existing scanner handles Bison's closing scope markers.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `ip_option_type` 1–4 and `ip_option_field` 1–5 | The 16-06 mappings in `_Actions.header` and `_IP_OPTION_FIELDS` passed all 20 combinations, including five invalid pairs and the presence flag for type. |
| `icmp_hdr_expr` 1 and `icmp_hdr_field` 1–7 | All seven fields, including the overlapping echo, gateway and MTU layouts. |
| `igmp_hdr_expr` 1 and `igmp_hdr_field` 1–4 | Type, checksum, maximum response time and group, including the 32-bit integer group field. |
| `ip6_hdr_expr` 1 and `ip6_hdr_field` 1–9 | All nine fields, including the traffic class bits, 20-bit flow label, hop-limit assignment and both 128-bit addresses. |
| `icmp6_hdr_expr` 1 | The expression handler accepts all ten grammar fields, including param-problem and max-delay. Reuse these mappings and tests when reviewing `icmp6_hdr_field` in 16-08. |

### Verification for 16-07

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 669 tests including 61 new cases. Tests cover invalid neighbors,
  GRE inner headers, included anonymous chains, emission and reparsing.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,933 tests including the modular cases. Five local fidelity checks
  skipped because the runner could not find `nft`. The CLI suite was
  excluded for this intermediate batch.
- An isolated `nft --check` run with 30 `describe` commands confirmed
  every new header field's datatype and width. No host rules were applied.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60 inputs
  still fail syntax parsing.

17 of 54 semantic batches are complete. No grammar or corpus files changed.

## Batch 16-06 · 2026-12-21

The [modular parser](nftables_lark/modular.py) projects Ethernet, VLAN,
ARP and IPv4 fields as `HeaderExpression` and IPv4 options as
`IpOptionExpression`. They appear in source order on the result and
owning statement. Callers unpacking `expressions` by position should now
expect the selector before its comparison value or set reference.

Offsets and widths count bits from the selected header or option.
`typeof` retains the field's actual width, including sub-byte fields
and compound ARP addresses. Inner header offsets remain relative to
their own header. Resolving the enclosing tunnel belongs to later work.

```python
from nftables_lark import parse_modular

result = parse_modular("rule ip t c ip ttl 64 ip option ra exists")
ttl, value, option, present = result.expressions
assert (ttl.key, ttl.offset, ttl.bits, value.value) == ("IPHDR_TTL", 64, 8, "64")
assert option.flags == 1 and present.value is True
```

### Action inventory

The [eight productions and 35 explicit actions](doc/compiler/semantic-batches.md#16-06--16_expr_selectors--35-actions)
are covered by the [header regressions](tests/test_modular_headers.py).
`_Actions.header` builds the values, `project` assigns statement ownership,
and `typeof_atom` reuses the same field metadata.

| Bison alternatives | Implementation and regression coverage |
| --- | --- |
| `eth_hdr_expr` 1 and `eth_hdr_field` 1–3 | Ethernet source, destination and type, including an inner GRETAP selector |
| `vlan_hdr_expr` 1 and `vlan_hdr_field` 1–5 | VLAN ID, PCP, type and distinct CFI and DEI keys for the same bit |
| `arp_hdr_expr` 1 and `arp_hdr_field` 1–9 | Five fixed fields and four Ethernet or IPv4 address selectors, including concatenated map keys |
| `ip_hdr_expr` 1 and `ip_hdr_field` 1–12 | All IPv4 fields, offsets, widths, source locations, GRE nesting and emitter round trip |
| `ip_hdr_expr` 2–3 | Option fields, implicit and explicit type presence checks, assignment, five invalid combinations and included-file diagnostics at the IP token |

The existing scanner handles Bison's closing scope markers. Reuse the
option mappings in 16-07 when checking each option type and field alternative.

### Verification for 16-06

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 608 tests including 50 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,872 tests including the modular cases. Five local fidelity checks
  skipped because the runner could not find `nft`. The CLI suite was
  excluded for this intermediate batch.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60
  inputs still fail syntax parsing.
- Isolated `nft --check` runs with `describe` confirmed datatypes and
  widths for all 29 named fields. Native checks accepted five option
  matches and rejected RA with ptr or addr and RR, LSRR or SSRR with
  value. The diagnostics identified the initial IP token.
- For the [original assignment example](TODO.md), the parser accepts
  `ip option ra length set $n` with a prior definition. The extra 15
  before set in the original example is invalid syntax. The isolated
  checker parsed `ip option ra length set 4` but reported “Operation not
  supported” during rule processing. No host rules were applied.

16 of 54 semantic batches are complete. No grammar or corpus files changed.

## Batch 16-05 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now projects raw payload
reads and writes as `RawPayloadExpression` in the result and the owning
statement. Offsets and widths count bits. A CT assignment exposes
`RuleStatement.ct_key` and `ct_direction` separately from its right-hand
expressions. Direction is −1 when omitted, 0 for original and 1 for reply.
Statements without a CT target leave both fields at `None`.

```python
from nftables_lark import parse_modular

rule, = parse_modular("rule inet t c ct original zone set @th,0,16").rules
stmt, = rule.statements
raw, = stmt.expressions
assert (stmt.ct_key, stmt.ct_direction) == ("NFT_CT_ZONE", 0)
assert (raw.base, raw.offset, raw.bits) == ("PROTO_BASE_TRANSPORT_HDR", 0, 16)
```

### Action inventory

The [seven productions and 36 explicit actions](doc/compiler/semantic-batches.md#16-05--16_expr_selectors--36-actions)
are covered by the [CT and raw payload regressions](tests/test_modular_payload.py).

| Bison alternatives | Python owner and behavior | Regression coverage |
| --- | --- | --- |
| `ct_key` 1–17 and `ct_key_dir` 1–7 | `_Actions.ct_key` shares the 16-04 read mapping with assignments. The final alternative of each rule forwards an optional-direction key. | All 16 ordinary keys and six directed keys |
| `ct_key_proto_field` 1–4 and `ct_key_dir_optional` 1–4 | `ct_key` preserves the IP or IP6 suffix and handles bytes, packets, average packet size and zone. | Four address keys and all direction combinations for reads and assignment targets |
| `payload_raw_len` 1 | `raw_length` accepts 1–512 bits after unsigned token validation. It also checks TCP option slices. | Both bounds, non-byte widths, zero, 513, overflow and included-file diagnostics |
| `payload_base_spec` 1–4 and `payload_raw_expr` 1 | `raw_payload` maps ll, nh, th and ih to their protocol bases. It stores the [unsigned offset](https://sources.debian.org/src/nftables/0.9.8-3.1%2Bdeb11u2/src/payload.c/#L1424), big-endian byte order and raw marker. `typeof_atom` retains the exact width. | All bases, invalid names, offset narrowing, set-reference distinction, assignments and anonymous chain emission round trip |

Full CT statement construction and evaluation remain separate from
recognizing a key. A syntactically valid assignment can still fail native
validation.

### Verification for 16-05

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 558 tests including 53 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,822 tests including the modular cases. Five local fidelity checks
  skipped because the test runner could not find `nft`. The CLI suite was
  excluded for this intermediate batch.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60
  inputs still fail syntax parsing.
- The isolated `nft --check` runner accepted 8-bit network and 1-bit
  transport reads with CT mark and original-zone assignments. It confirmed
  the unknown-base and zero-length errors and reported a 512-bit maximum
  for a 65,536-bit read and a 513-bit TCP option. The comparison
  `@nh,0,512 1 accept` passed parsing but failed later during rule processing
  with a value-too-large diagnostic. The parser limit does not guarantee
  that a particular comparison can be installed. No host rules were applied.

15 of 54 semantic batches are complete. No grammar or corpus files changed.

## Batch 16-04 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now records IPsec state,
routing and connection-tracking selectors as `XfrmExpression`,
`RouteExpression` and `CtExpression`. They appear before their comparison
values in `ModularResult.expressions` and the owning statement's tuple.
Callers unpacking these tuples by position should account for the new entries.

```python
from nftables_lark import parse_modular

result = parse_modular("rule inet t c ipsec in spnum 2 spi 10 ct reply packets 4")
state, spi, ct, count = result.expressions
assert (state.spnum, state.key, spi.value) == (2, "NFT_XFRM_KEY_SPI", "10")
assert (ct.direction, ct.key, count.value) == (1, "NFT_CT_PKTS", "4")
```

### Action inventory

The [10 productions and 23 explicit actions](doc/compiler/semantic-batches.md#16-04--16_expr_selectors--23-actions)
are covered by the [routing regressions](tests/test_modular_routing.py).

| Bison alternatives | Python owner and behavior | Regression coverage |
| --- | --- | --- |
| `xfrm_spnum`, `xfrm_dir`, `xfrm_state_key`, `xfrm_state_proto_key` and `xfrm_expr`, each 1–2 | `_Actions.xfrm` defaults the policy index to zero, checks the range 0–255 and records inbound (0) or outbound (1) policy. `typeof_atom` retains SPI, request ID and address types. | Both directions, both state keys, all four address keys, numeric boundaries, included-file error spans and map types |
| `nf_key_proto` 1–2, `rt_expr` 1–2 and `rt_key` 1–4 | `_NF_PROTOCOLS` and `_Actions.route` preserve explicit family selection. Only an explicit IPv6 next hop changes the routing key to `NFT_RT_NEXTHOP6`. | Implicit and explicit route keys, class ID, MTU, IPsec, invalid forms, assignment order |
| `ct_expr` 1–3 and `ct_dir` 1–2 | `_Actions.ct` distinguishes absent (−1), original (0) and reply (1) directions, including protocol-specific addresses. | All three forms, counters, protocol fields, address families, contextual keywords and anonymous chain emission |

Unqualified next-hop and connection-tracking address expressions leave
their datatype open for later protocol resolution. The implicit routing
key starts at `NFT_RT_NEXTHOP4`, matching Bison. Collection type inference
can use the enclosing family for CT addresses. The complete CT key inventory
and raw payload actions remain scheduled for 16-05.

### Verification for 16-04

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 505 tests including 39 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,769 tests including the modular cases. Five native fidelity
  checks skipped because the runner could not find `nft`. The CLI suite
  was excluded for this intermediate batch.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60
  inputs still fail syntax parsing.

14 of 54 semantic batches are complete. No grammar or corpus files changed.

## Batch 16-03 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now returns `SocketExpression`,
`TunnelExpression` and `NumgenExpression` in source order on both the result
and the owning statement. Positional consumers of `expressions` should
expect these selectors before comparison values. Original tokens remain
available for emission.

```python
from nftables_lark import parse_modular

result = parse_modular("rule inet t c socket mark 1 meta mark set numgen inc mod 8 offset 3")
socket, value, generator = result.expressions
assert socket.key == "NFT_SOCKET_MARK" and socket.level == 0
assert value.value == "1" and (generator.modulus, generator.offset) == (8, 3)
```

### Action inventory

All [eight productions and 35 actions](doc/compiler/semantic-batches.md#16-03--16_expr_selectors--35-actions)
are covered by the [16-03 regressions](tests/test_modular_socket.py).

| Bison alternatives | Python owner and behavior | Regression coverage |
| --- | --- | --- |
| `meta_key_unqualified` 1–22 | The 16-02 `_Actions.meta` and `_meta_key` mappings already handled these alternatives. | All 22 keys with and without the meta prefix, widths, byte orders, types and three compatibility spellings |
| `socket_expr` 1–2 and `socket_key` 1–3 | `_Actions.socket` maps transparent, mark and wildcard to level zero and retains an explicit cgroupv2 level. | Source spans, statement ownership, four cgroupv2 contexts, invalid neighbors and numeric bounds |
| `tunnel_key` 1–2 and `tunnel_expr` 1 | `core_value` projects the path boolean or integer ID. | Both keys, invalid spelling and anonymous chain round trip |
| `offset_opt` 1–2, `numgen_type` 1–2 and `numgen_expr` 1 | `offset` and `numgen` retain the mode and modulus, defaulting an absent offset to zero. | Both modes, decimal, octal and hexadecimal arguments, narrowing, overflow and emission |

The [original socket question](TODO.md) is resolved on the modular path.
The [scanner](doc/scanner.l#L343) and [Bison production](doc/parser_bison.y#L5621)
require `socket cgroupv2 level NUM`. It works in a match, assignment,
`typeof` and `describe`. Bare `cgroup` is a metadata key. Neither
`socket cgroup level NUM` nor `socket cgroupv2 NUM` is accepted.

Numeric tokens first pass the unsigned 64-bit check. The projection uses
32-bit fields for [socket levels](https://github.com/torvalds/linux/blob/master/net/netfilter/nft_socket.c)
and [generator modulus and offset](https://home.regit.org/~regit/libnftables/html/numgen_8c_source.html).
Kernel evaluation is outside this parser batch. Hash offsets share the
token check. Full hash construction remains with 50-06.

### Verification for 16-03

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 466 modular tests including 52 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,730 tests including the modular cases. Five native fidelity
  checks skipped because the test runner could not find `nft`. The CLI
  suite was excluded for this intermediate batch.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted inputs passed
  modular semantic processing and produced 30 commands. The same 60
  inputs still fail syntax parsing.

13 of 54 semantic batches are complete. No grammar or corpus edits were
needed for this batch.

## Batch 16-02 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now includes packet metadata
selectors in `ModularResult.expressions` and the owning statement's
`expressions` tuple. **Callers that unpack by position must account for
the selector before its comparison value.** Assignment targets are available
separately as `RuleStatement.meta_key`. A variable definition retains its
original tokens and the initializer referenced by later uses.

```python
from nftables_lark import parse_modular

result = parse_modular("define x = -1; rule t c meta length $x")
constant, selector, use = result.expressions
assert constant.value == -1 and use.value.definition.initializer is constant
assert selector.key == "NFT_META_LEN" and selector.bits == 32
```

### Action inventory

The [four productions and 19 explicit actions](doc/compiler/semantic-batches.md#16-02--16_expr_selectors--19-actions)
are covered by [metadata and initializer regressions](tests/test_modular_meta.py).
The [core value tests](tests/test_modular_values.py) also check the updated
expression order.

| Bison alternatives | Python owner and behavior | Regression coverage |
| --- | --- | --- |
| `initializer_expr` 1–4 | `_Actions.directive` forwards RHS and list trees, creates an empty set or narrows the negated unsigned token to a signed host-order 32-bit constant. `core_value` returns the bound object once. | Empty set, redefinition, decimal, octal, hexadecimal, wraparound, overflow, malformed negatives and locations |
| `meta_expr` 1–2 and `meta_key` 1–2 | `_Actions.meta`, `_meta_token` and `_meta_key` preserve the source spelling and prefix while normalizing key identity. `statement` separates assignment targets from values. | Explicit and bare keys, compatibility spelling, assignment forms, flow, notrack and anonymous-chain emission round trip |
| `meta_key_qualified` 1–15 | `MetaExpression` records the symbolic kernel key, datatype, width, byte order and location. `typeof_atom` uses the same metadata. | All 15 qualified keys, shared type metadata, unknown key and contextual use of bare ibrpvid |

The [nftables metadata templates](https://sources.debian.org/src/nftables/1.1.3-1/src/meta.c/#L1681)
supply field widths and byte orders. That release predates
[ibrhwaddr](https://lwn.net/Articles/1049470/), modeled here as a 48-bit
Ethernet address in network order. The remaining unqualified key inventory
and tests belong to 16-03. Full evaluation of forwarded RHS trees is deferred.

### Grammar status

12 of 54 semantic batches are complete. The plan does not assign a batch
number to the first grammar edit. Fix confirmed syntax discrepancies when
encountered. The default parser switch requires a separate parity review.

The corpus report matched the [baseline](reports/modular-batches.txt).
`tools.batch_grammar.main()` returned 1 with 27 accepted and 60 rejected
samples. All 27 accepted samples passed modular processing and produced
30 commands. Of the 60 rejected samples, 52 first failed at a closing brace.
In a separate in-memory retry, inserting only a semicolon before each
offending closing brace made 50 samples parse. The
[Bison chain rule](doc/parser_bison.y#L2197) and
[numbered chain rule](nftables_lark/grammar/90_s8_top.lark#L235)
both require a separator. Review the fixtures before relaxing that rule.
No grammar or corpus files changed.

### Verification for 16-02

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 414 modular tests, including 39 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,678 tests including the modular cases. Five native fidelity tests
  skipped because the runner could not find `nft`. The CLI suite was excluded
  for this intermediate batch.

## Batch 16-01 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now projects FIB and OS
fingerprint selectors in source order on both the result and their owning
statement. Set and map declarations preserve the difference between
`type` and `typeof`, including ordered key and value terms and interval
values. The numbered grammar and default parser are unchanged.

```python
from nftables_lark import parse_modular

result = parse_modular("map t m { typeof ip saddr : interval ip6 daddr . udp dport; }")
clause = result.declarations[0].value
assert clause.origin == "typeof" and clause.value_interval
assert [atom.datatype for atom in clause.value] == ["ipv6_addr", "inet_service"]
```

### Action inventory

The [12 productions and 27 explicit actions](doc/compiler/semantic-batches.md#16-01--16_expr_selectors--27-actions)
are covered by [selector regressions](tests/test_modular_selectors.py).

| Bison alternatives | Python owner and behavior | Regression coverage |
| --- | --- | --- |
| `primary_typeof_expr` 1, `typeof_expr` 1–2, `typeof_key_expr` 1–2 | `_Actions.collection`, `typeof` and `typeof_atom` preserve term tokens, locations and known datatypes. Only the outer concatenation is flattened. | Explicit and inferred keys, family-dependent CT addresses, hash input, raw payload, TCP options and unsupported tunnel serialization |
| `typeof_verdict_expr` 1–2, `typeof_data_expr` 1–4 | `typeof_data` handles single and concatenated selectors, intervals, host-order 16-bit queue values and a nonconstant accept placeholder for verdict. | Three-part concatenation, interval, queue, verdict, unknown names and unsupported selector diagnostics |
| `set_block_expr` 1–2 | `project` forwards a literal set tree or bound variable to `ModularResult.set_blocks`. | Variable initializer and literal element command |
| `fib_expr` 1, `fib_result` 1–4, `fib_flag` 1–5, `fib_tuple` 1–2 | `fib` combines flag bits, checks address and interface combinations and translates check to OIF with the presence bit. | All results and flags, repeated bits, all three errors with tuple spans, collection keys and anonymous chains |
| `osf_expr` 1–2, `osf_ttl` 1–3 | `core_value` retains the version flag and exact, loose or skipped TTL comparison. | All six combinations and an anonymous-chain emission round trip |

The [tunnel expression operations](https://marc.info/?l=netfilter-devel&m=174837577701356&w=2)
lack a serialization callback. The modular path rejects that selector where
Bison checks for the callback. A serializable expression can still have
unknown type metadata. Its selector term survives with `None` for unresolved
fields, for example `ct original saddr` in an inet table. Full set literal evaluation and
object-map construction remain with later batches.

### Verification for 16-01

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed 375 tests including all 34 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,639 tests, including the modular cases. Five native fidelity tests
  skipped because the runner could not find `nft` on PATH. The CLI suite was
  excluded for this intermediate batch.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted samples passed
  modular semantic processing and produced 30 commands. The same 60 samples
  still fail syntax parsing.
- FIB and OSF constants were checked against the installed Linux headers
  `nf_tables.h` and `nfnetlink_osf.h`. Native comparison could not run
  because the sandbox denied Netlink socket initialization.

## Batch 90-01 · 2026-12-21

The [modular parser](nftables_lark/modular.py) now exposes ordered
`ModularResult.commands`. Each `ModularCommand` carries the normalized verb,
the selected grammar body, tokens without the outer separator and a source
span. Existing rule and declaration projections consume this same sequence.
Detailed command payloads remain scheduled for 90-02 onward.

```python
from nftables_lark import parse_modular

result = parse_modular("table ip t; list ruleset")
assert [cmd.verb for cmd in result.commands] == ["add", "list"]
assert result.commands[0].tokens == ("table", "ip", "t")
```

### Action inventory

All [26 actions](doc/compiler/semantic-batches.md#90-01--90_s8_top--26-actions)
are covered on the modular path. The [command tests](tests/test_modular_commands.py)
exercise the following groups.

| Bison alternative | Python implementation | Regression coverage |
| --- | --- | --- |
| `input` 2 and `line` 1–4 | `_lines` and `_Actions.commands` skip separators and directives, include the separator in terminated spans and emit the final EOF command once. | Empty input, mixed separators, EOF, 1,100-rule block |
| `base_cmd` 1–16 | `_Actions.commands` forwards all 16 alternatives including implicit add. `ScopedLexer` handles keyword scope. | One dispatch case per alternative |
| `common_block` 1 | `_ModularIncludes` uses the [shared resolver](nftables_lark/includes.py) to splice ordered input or block rows before binding. | Globs, nested blocks, source locations, cycles, depth, missing and unbalanced files, anonymous chain round trip |
| `common_block` 2–4 | `_Actions.bind` and `directive` reject duplicate visible definitions, bind redefinitions after the initializer and remove local bindings. | Visible duplicate and cross-file bindings plus [15-01 lifetime tests](tests/test_modular_expressions.py) |
| `common_block` 5 | `_parse_input` recovers at separators up to the requested error limit. | Root and nested syntax errors, quoted separators, abort limit |

Bison's list allocation, string freeing and manual scanner termination at
EOF are C-only operations. Python storage and Lark's input end handle them.

### Behavior to remember

- Use `parse_modular(text, source_name, resolve_includes=True, include_paths=[directory])`
  for trusted files. Without that flag the CST retains includes and reads no
  include files. The search defaults to the working directory. Each fragment
  must balance independently. The default depth limit is 16.
- A nested `define` now rejects an already visible outer name. Use
  `redefine` for a local replacement.
- By default syntax errors still raise Lark's first `UnexpectedInput`.
  With `max_errors` above one, inspect `ModularSyntaxError.errors` for root
  input diagnostics. Included files and semantic errors remain fail-fast.
  Errors never return partially accepted commands.

### Verification for 90-01

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular*.py`
  passed all 341 modular tests, including 31 new cases.
- The full suite ran in two parts with 1,639 passes and zero failures.
  `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short --ignore=tests/test_cli.py`
  passed 1,605 tests including the modular cases. Five native fidelity checks
  skipped because the `nft` executable was unavailable.
  `.venv/bin/python -m pytest -q -rs -p no:cacheprovider tests/test_cli.py`
  passed all 34 CLI tests.
- `tools.batch_grammar.main()` returned 1 with output identical to the
  [baseline](reports/modular-batches.txt). All 27 accepted samples passed
  modular semantic processing and produced 30 commands. The same 60 samples
  still fail syntax parsing.

## Batch 15-02 · 2026-12-20

The [modular parser](nftables_lark/modular.py) covers the
[10 productions and 27 explicit actions](doc/compiler/semantic-batches.md#15-02--15_expr_core--27-actions).
`ModularResult.expressions` lists core values in source order, including
initializers. `RuleStatement.expressions` contains only that statement's
values. A jump or goto owns its target. Nested statements own their values.

- `_Actions.project` forwards both alternatives of `set_ref_expr` and
  `symbol_stmt_expr` and the variable alternative of `symbol_expr` without
  duplicating values. References reuse the bindings established in 15-01.
- `_Actions.core_value` handles `symbol_expr` alternative 2,
  `set_ref_symbol_expr` and `integer_expr`. It separates set names from
  plain values and normalizes unsigned 64-bit integers to decimal symbols.
  Original tokens remain available for emission.
- Both `boolean_keys` alternatives feed `boolean_expr` as host-order 8-bit
  constants. All 14 `keyword_expr` alternatives yield plain symbols.
  The existing scanner handles the Bison lexer scope markers.
- All six `verdict_expr` alternatives produce a `Verdict` with the native
  code. Both `chain_expr` alternatives preserve the target as a bound
  variable or a host-order string constant with its byte length in bits.

These projections leave contextual typing, set lookup and chain existence
checks to later evaluation. The grammar and default parser are unchanged.

```python
from nftables_lark import parse_modular

selector, number, verdict = parse_modular("rule ip t c meta mark 0xff jump dest").expressions
assert number.value == "255" and verdict.target.value == "dest"
```

All 310 modular tests passed, including 34 new [core value regressions](tests/test_modular_values.py)
covering source spans, overflow, bindings, statement ownership and emitter round trips.
The separate run of existing tests excluded the CLI and the new file.
It passed 1,540 tests. Five fidelity tests skipped because `nft` was unavailable.

## Batch 15-01 · 2026-12-20

The [modular parser](nftables_lark/modular.py) now handles the
[12 productions and 21 explicit actions](doc/compiler/semantic-batches.md#15-01--15_expr_core--21-actions)
for device lists, collection types, policies, reject and queue operands,
and variable references. The grammar and default parser are unchanged.

- `_Actions.flowtable` handles both `flowtable_expr` alternatives, list
  construction and both member forms. `DeviceList` distinguishes a whole
  variable from an ordered tuple of members. Literal names must occupy
  1–15 UTF-8 bytes. The grammar handles trailing commas and `opt_newline`.
- `_Actions.collection` and `datatype` handle `data_type_atom_expr`,
  concatenated `data_type_expr` and all five `type_identifier` alternatives.
  `CollectionType` separates keys from map values. Each atom preserves
  spelling, canonical type, location and available width and byte order.
  Unmodeled metadata stays `None`. The [nftables classid type](https://sources.debian.org/src/nftables/1.1.3-1/src/meta.c/#L1175)
  maps to the local `tc_handle` type.
- `policy_expr` and `chain_policy` produce a `ChainPolicy` with accept
  (1), drop (0) or a bound variable. `_Actions.operands` exposes numeric
  and named `reject_with_expr` codes and simple `queue_expr` values or
  range endpoints through `RuleStatement.operands`.
- `_Actions.bind`, `directive` and `reference` resolve `variable_expr`
  in source order across table, chain and anonymous chain scopes.
  Definitions take effect after their initializer. Earlier uses retain
  their original binding across redefinition or removal. Unknown names
  raise a located `SemanticError` with a suggested visible name when close.

**Compatibility change.** Supply definitions before use, including for
hook priorities and devices. The modular path does not expand includes.
`ModularResult.variables` records uses and their definition tokens, leaving
full initializer evaluation to later batches.

```python
from nftables_lark import parse_modular

result = parse_modular("define low = 4\nrule ip t c queue num $low - 0x10")
lo, hi = result.rules[0].statements[0].operands
assert lo.value.definition.tokens == ("4",) and hi.value == 16
```

[Expression regressions](tests/test_modular_expressions.py) add 31 cases.
All 276 modular tests passed. The grammar report matched the baseline
with 27 accepted inputs and 60 syntax rejections. All 27 accepted inputs
also passed modular semantic processing. The broader run excluded
`tests/test_cli.py` and passed 1,540 tests. Five fidelity tests skipped
because the `nft` executable was unavailable.

## Batch 10-01 · 2026-12-20

The [modular parser](nftables_lark/modular.py) exposes ordered named-chain
rules through `parse_modular(...).rules`. The CST and existing declarations
remain available. Inline chains belong to the enclosing statement's
`rules` tuple. A meter's `inner` statement is counted only within its owner.

```python
from nftables_lark import parse_modular

rule, = parse_modular('add rule inet t last counter accept comment "ok"').rules
assert rule.chain == "last" and rule.num_stmts == 2
assert [stmt.kind for stmt in rule.statements] == ["counter_stmt", "verdict_stmt"]
assert rule.comment == "ok"
```

| Production and alternatives | Implementation and [regression evidence](tests/test_modular_rules.py) |
| --- | --- |
| stmt_separator, both forms | The existing grammar consumes newlines and semicolons. Adjacent rules stay separate and blank lines create no statements. |
| identifier, including LAST, and string | _text preserves unquoted values, including last and wildcard spellings. It removes only the surrounding double quotes. Raw tokens remain available for emission. |
| comment_spec, alternative 1 | validate_comments checks the unquoted UTF-8 byte length against the [libnftnl limit](https://marc.info/?l=netfilter-devel&m=159903800323283&w=2) of 128. Overflow points to the offending value across declarations, ordinary rules and anonymous chains. |
| rule, alternatives 1–2 | _Actions.rule distinguishes absent and empty comments. The body span excludes the comment, which has its own value span. Tests cover add, insert, replace, chain blocks and emitter round trips. |
| stmt_list, alternatives 1–2, and stmt | _Actions.statement forwards the selected production and preserves statement order and spans. Nested chains and meters retain their own statements. |

The numbered grammar inlines rule_alloc. The tuple length supplies its count.
When reviewing [90-13](doc/compiler/semantic-batches.md#90-13--90_s8_top--15-actions),
reuse that behavior. Python owns the statement storage, so Bison's linked-list
allocation, splice and free operations need no separate implementation.
Detailed operand semantics remain with the subsequent expression and
statement batches. The default parser and numbered grammar files are unchanged.

### Verification for 10-01

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular_rules.py tests/test_modular_scanner.py tests/test_modular_semantics.py`
  passed all 245 tests, including 33 new rule cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short` ran in
  two parts. With `--ignore=tests/test_cli.py`, 1,509 passed and five
  native checks skipped because nft was unavailable. With `tests/test_cli.py`,
  all 34 passed. Combined total was 1,543 passed, five skipped and zero
  failures. The focused cases are included in the total.
- The syntax comparison in `tools/batch_grammar.py` returned 1 with the
  [existing report](reports/modular-batches.txt) unchanged. A separate
  parse_modular pass projected all 27 accepted samples with 29 top-level
  rules. The other 60 samples still fail syntax parsing.

## Batch 00-05 · 2026-12-20

[scanner.py](nftables_lark/scanner.py) now covers the final eight close
actions at [parser_bison.y lines 1136–1144](doc/parser_bison.y#L1136).
The [scanner tests](tests/test_modular_scanner.py) compare the mapped
conditions with all 56 Bison close actions. This verifies the inventory.
Behavioral tests cover the transitions below. Full syntax and semantic
parity remain open.

| Scope suffixes | Behavior verified |
| --- | --- |
| type | Chain type ends before hook, so filter can be reused as a priority. A CT helper keeps the type scope through its protocol clause. |
| th, udp, udplite | Transport selectors release their field names. Raw @th offsets restore the enclosing @ scope. Nested expressions return to CT. |
| log | TCP and IP flag lists restore the surrounding log options. Quoted keywords remain valid prefixes after a failed parse. |
| synproxy | The synproxy_stmt_alloc reduction retains option keywords until the statement ends. Named references and MSS aliases are tested. |
| tunnel | Inner IP fields return to tunnel configuration. A later command can reuse ttl as a table name. |
| xt | Both compatibility arguments stay in scope until the next statement. The separate Bison diagnostic for unsupported xtables syntax belongs to the xt_stmt action. |

The scanner now handles all conditions in the keyword metadata. Global
and INITIAL spellings still use Lark's contextual lexer. No grammar files
or keyword metadata changed. Next, 10-01 covers separators, identifiers,
strings, comments, rules and statement lists.

### Verification for 00-05

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular_scanner.py tests/test_modular_semantics.py`
  passed 212 tests, including 35 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --ignore=tests/test_cli.py --tb=short`
  passed 1,476 tests with zero failures. Five native fidelity checks skipped
  because nft was unavailable. The default CLI suite was excluded.
- `.venv/bin/python tools/batch_grammar.py` exited 1 with the same 27
  accepted and 60 rejected samples. The output matched the [prior syntax
  report](reports/modular-batches.txt) byte for byte.

## Batch 00-04 · 2026-12-20

[scanner.py](nftables_lark/scanner.py) handles the 12 close actions at
[parser_bison.y lines 1124–1135](doc/parser_bison.y#L1124). Fifteen opening
tokens share these scopes. The numbered grammar and keyword metadata
are unchanged.

| Scope suffixes | Behavior covered by [the scanner regressions](tests/test_modular_scanner.py) |
| --- | --- |
| quota, rate | Quota units and usage stay scoped. The rate clause takes over from limit, including byte rates and packet bursts. |
| queue | Legacy queue arguments retain their scope after queue_stmt_alloc. The flags and to forms release their words at the next statement. |
| reject, reset, tcp | TCP closes before reset in reject with tcp reset. Reset commands release plural object names at the next command. Raw TCP options recover TCP scope after @. |
| rt, tproxy | rt, rt0, rt2 and srh share the routing scope. A family selector returns control to the routing or transparent proxy expression. |
| sctp, sctp_chunk | Chunk fields use the nested scope. Both scopes close before the next statement or enclosing CT expression. |
| secmark, socket | Secmark scope ends at command boundaries. Socket cgroupv2 requires level. A malformed selector leaves the cached parser clean. |

The scanner checks the parser transition for queue_stmt_alloc alongside
nat_stmt_alloc. This keeps the legacy queue scope visible after the opener
has been reduced, including during callback-free lookahead.

### Verification for 00-04

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular_scanner.py tests/test_modular_semantics.py`
  passed 177 tests, including 41 new cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --ignore=tests/test_cli.py --tb=short`
  passed 1,441 tests with zero failures. Five native fidelity checks skipped
  because nft was unavailable. The default CLI suite was excluded.
- `.venv/bin/python tools/batch_grammar.py` exited 1 and reproduced the
  [prior syntax report](reports/modular-batches.txt) byte for byte.
  The same 27 samples parsed and 60 were rejected.

## Batch 00-03 · 2026-12-20

[scanner.py](nftables_lark/scanner.py) now covers all twelve scope closures
at [parser_bison.y lines 1112–1123](doc/parser_bison.y#L1112). Fifteen
opening token types use these scopes. The numbered grammar files and
keyword metadata are unchanged.

| Scope suffixes | Behavior covered in [test_modular_scanner.py](tests/test_modular_scanner.py) |
| --- | --- |
| igmp, mh, osf | Header fields and OS fingerprint options become ordinary names after a match. |
| import, list, monitor | Formats, event names and object names are released before the next command. |
| ipsec, meta | A nested IPsec selector returns to the enclosing hash before mod. The secpath alias stays reserved in a meta assignment and becomes an identifier after a completed selector. |
| limit, numgen | Rate and generator keywords are scoped. Reserved words cannot silently become unquoted limit names. |
| nat | SNAT and DNAT keep NAT active through nat_stmt_alloc and family selection. Masquerade and redirect share the scope. A literal snat or dnat inside a CT assignment restores CT. |
| policy | Set policies release memory and performance before a subsequent chain declaration. |

The scanner checks the LALR transition for nat_stmt_alloc because reducing
the opener removes its token from the stack. When a contextual keyword
fails during lookahead, the scanner retries an identifier only if that
interpretation succeeds outside the reserved scope. The retry retains
the original source coordinates.

### Verification for 00-03

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular_scanner.py tests/test_modular_semantics.py`
  passed 136 cases on Lark 1.2.2, including 39 new regressions.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --ignore=tests/test_cli.py --tb=short`
  passed 1,400 tests with zero failures. Five native checks skipped because
  nft was unavailable. This run excluded the default CLI tests.
- `.venv/bin/python tools/batch_grammar.py` reproduced the [existing report](reports/modular-batches.txt)
  byte for byte. It exited 1 with 27 accepted and 60 rejected syntax samples.
  The next batch covers quota, queue, rate and other scanner contexts.

## Batch 00-02 · 2026-12-20

[scanner.py](nftables_lark/scanner.py) now handles the 12 close actions
at [parser_bison.y lines 1100–1111](doc/parser_bison.y#L1100). They cover
15 opening tokens. The existing modular grammar and keyword metadata are
unchanged.

| Scope suffixes | Behavior and [regression tests](tests/test_modular_scanner.py) |
| --- | --- |
| eth, fib, frag, hbh, vlan | Field names can immediately be reused as jump targets after a match. |
| export | XML, JSON and VM JSON stop reserving format words before the next command. |
| fwd, ip, ip6 | Family names release their scope before a table name or forwarding destination. Header fields and IP options release theirs after the selector. |
| gre | GRE header fields keep their scope. GRE and GRETAP release it before an inner header, exposing the enclosing CT expression until IP takes over. |
| hash | JHASH and SYMHASH share a scope. Seed is reserved inside a hash and available again after a failed parse. |
| icmp | ICMP and ICMPv6 share a scope. Code and max-delay can be reused outside the selector. |

### Verification for 00-02

- `.venv/bin/python -m pytest -q -p no:cacheprovider --tb=short tests/test_modular_scanner.py tests/test_modular_semantics.py`
  passed 97 cases with Lark 1.2.2, including 33 new scanner cases.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --ignore=tests/test_cli.py --tb=short`
  passed 1,361 cases. Five native fidelity checks skipped because nft was
  unavailable. The default CLI suite was excluded from this modular change.
- `.venv/bin/python tools/batch_grammar.py` still exits 1. Its output matches
  the [prior report](reports/modular-batches.txt) byte for byte. The existing
  60 syntax rejections out of 87 samples remain open.

### Packaging decision

Keep egberts/nft_lark as the upstream grammar and tester repository.
Bundle the grammar files and keyword metadata with the consuming Python
package via [pyproject.toml](pyproject.toml). No separate PyPI distribution
is planned for the grammar. Release 1 was reported by the maintainer.
Verify its tag and contents before attributing the local files to that release.

## Batch 00-01 · 2026-12-20

[scanner.py](nftables_lark/scanner.py) handles the twelve close actions at
[parser_bison.y lines 1088–1099](doc/parser_bison.y#L1088). The modular
parser loads [keyword conditions](nftables_lark/grammar/keyword_contexts.json)
from the package. ScopedLexer checks the reductions triggered by the next
word on a copy of the parser stacks with callbacks disabled. Reducing the
owning production removes its opener and exposes the enclosing scope.
No mutable scope stack is shared across parses. TCP option syntax closes
the @ scope before the option type.

| close_scope suffixes | Regression evidence in [test_modular_scanner.py](tests/test_modular_scanner.py) |
| --- | --- |
| ah, arp, comp, dccp, dst, esp | Selector fields become ordinary jump targets after the match. Shared TCP fields still work. |
| at | Raw payload ll and nh, TCP option offsets and names after the expression. |
| ct | The second label in `ct label label` is a string. Nested selectors restore the outer CT scope. Positions survive reclassification. |
| counter, last, dup | Scoped arguments, quoted names and keyword reuse after a statement. |
| destroy | Nested counter commands, command boundaries and restoration inside CT assignments. |

The remaining scanner batches still rely on Lark's contextual choice for
shared spellings. The lexer uses Lark's ContextualLexer plugin and parser
state interfaces, exercised here with Lark 1.2.2. Rerun the interleaved and
failed-parse tests when changing Lark versions.

### Verification for 00-01

- `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_modular_scanner.py tests/test_modular_semantics.py --tb=short`
  passed 64 cases, including 27 new scanner regressions.
- Built a wheel from an isolated copy, checked it contained the keyword
  metadata and parsed `add rule ip t c ct label label` from the unpacked wheel.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --tb=short` passed
  1,362 tests in 496.61 seconds. Five native fidelity cases skipped because
  the nft executable was unavailable.
- `.venv/bin/python tools/batch_grammar.py` returned 1 and reproduced
  [the earlier report](reports/modular-batches.txt) byte for byte. The 60
  existing syntax rejections remain open.
- [requirements.txt](requirements.txt) pins `lark==1.2.2` alongside the
  editable test install. Both the imported module and distribution metadata
  reported 1.2.2. The local backup labeled 1.3.1 imported lark-parser 0.12.0,
  which rejects the lexer plugin option. A clean 1.3.1 remains unverified.

## Batch 90-10 · 2026-12-20

Based on master at `bffd6bd`. The [source index](doc/compiler/semantic-batches.md)
groups 32 explicit actions in 12 productions. The numbered grammar files are
now tracked. [modular.py](nftables_lark/modular.py) assembles them and supplies
the missing stmt rule. The syntax comparison tool uses the same cached parser.

```python
from nftables_lark import parse_modular

result = parse_modular('add secmark inet t sm { "label"; comment "audit"; }')
entry, = result.declarations
assert (entry.family, entry.table, entry.value.name) == ("inet", "t", "sm")
```

| Bison production and alternatives | Implementation | Regression evidence |
| --- | --- | --- |
| ct_expect_block, connlimit_block, limit_block, secmark_block, synproxy_block (1, 4, 5) | _Actions.object initializes one ObjectDecl, retains ordered configs and common statements, and raises SemanticError at a repeated comment. | test_object_accumulator, test_duplicate_comment_points_at_second_clause, test_block_order_and_separate_comment_owners |
| hook_spec (1), chain_type (1–3) | _Actions.hook records a BaseChainHook with scoped owner, type, known hook, device expressions and source locations. | test_priority_and_spans, test_hook_errors |
| prio_spec (1), extended_prio_name (1 and default), extended_prio_spec (1–5), int_num (1–2) | _Actions.priority preserves variables, normalizes named offsets and interprets 32-bit priority bits as signed. Flowtables share this conversion. | test_priority_and_spans, test_flowtable_uses_same_priority_semantics, test_delete_chain_and_numeric_overflow |
| dev_spec (1–4) | _Actions.devices handles absent, literal, variable and list forms. Literal interface names must contain 1–15 bytes. | test_devices_and_variable_priority, test_interface_byte_boundary_and_trailing_comma, test_hook_errors |

Python manages object lifetimes. Bison cleanup calls need no separate port.
The modular result exposes the full CST and the migrated declarations only.
Variable references carry type information pending symbol binding. Common
directives remain in source order pending include and scope processing.
Configuration payloads remain token sequences for their respective batches.
The default parse API and its downstream compiler still use nftables.lark.

### Verification for this batch

- `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_modular_semantics.py`
  passed all 37 [regression cases](tests/test_modular_semantics.py), including
  emission of modular objects and reparsing with both grammars.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider --ignore=tests/test_cli.py --tb=short`
  passed 1,301 tests with five skips because the nft executable was unavailable.
- `.venv/bin/python -m pytest -q -rs -p no:cacheprovider tests/test_cli.py --tb=short`
  passed all 34 CLI tests. Together the two suite runs gave 1,335 passes,
  five skips and zero failures. The 37 focused cases are included in that total.
- `.venv/bin/python tools/batch_grammar.py` reproduced the prior syntax report
  byte for byte (27 accepted, 60 rejected, exit 1). The existing syntax gaps
  remain open.

## Earlier baseline at 0ec17da

The available master checkout was at `0ec17da`. The original two-pass
request is implemented in precompile.py. The repository also contains
typed rule analysis, IR lowering and optimization, control-flow and execution
graphs, data dependencies and symbolic IPv4 propagation. See the
[source map](doc/SOURCE-MAPPING.md) for the corresponding tests.

Earlier chat work covered typeof, explicit add/create forms, rename and
address comments. Recheck those areas against this checkout before claiming
the audit complete. The working tree already contained TODO edits, numbered
grammar fragments, keyword_contexts.json and a modified Vim syntax submodule.
The handoff retains those notes and leaves the other changes alone.

## Verification

- `.venv/bin/python -m nftables_lark tests/sample.nft --tree` produced an
  input tree with a table command.
- The [specification example](doc/PROJECT_SPEC.md) resolved the forward jump.
  Changing the declaration to c produced an unresolved binding and diagnostic.
  Both documents emitted and reparsed successfully.
- The local Bison digest differs from the inventory note. See
  [references](doc/REFERENCES.md) before refreshing reports.
- `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_precompile.py`
  passed all 18 tests. The same command without the test path ran the full
  suite in 477.69 seconds with 1,298 passed and 5 skipped. This run did
  not print skip reasons. Use `-rs` to inspect them on the next run.
- All local links in the nine handoff files and all module and test paths
  in the source map were checked against this checkout.

## Open task — Bison semantic actions

At the earlier baseline, the twelve numbered modules from 00_lexical.lark through 90_s8_top.lark and keyword_contexts.json were present locally and untracked. The active parser still loads nftables.lark. The earlier test results describe that parser. Integration and semantic parity remain open. Use the pending block audit as the first comparison batch.

See the [semantic port plan](doc/IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).

## Semantic implementation queue

The [implementation plan](doc/IMPLEMENTATION-PLAN.md) sequences 54 batches.
The pilot is recorded above. The source inventory
covers 486 productions including 56 scanner close rules. It counts 1,218
explicit action blocks across 440 productions, including shared and C-only work.

The experimental `.venv/bin/python tools/batch_grammar.py` supplies stmt
in memory. It accepted 27 of 87 existing syntax samples. Of 60 rejections,
52 occurred at a closing brace. See [case details](reports/modular-batches.txt).
This earlier comparison predates the scoped lexer in 00-01.
It measures syntax differences only. The existing parser passed 136 selected
corpus, compiler and analysis tests. Neither result certifies semantic parity.
