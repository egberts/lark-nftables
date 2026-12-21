# Implementation plan

## Semantic implementation queue

Use the [54 source batches](doc/compiler/semantic-batches.md) as individual
implementation tasks. Start with **90-10** as a pilot for secmark and
synproxy. Capture current behavior first. Revisit the pilot after the
scanner and declaration work. Batch IDs describe source groups, not priority.

| Order | Batches | Deliverable and acceptance check |
| --- | --- | --- |
| Pilot | 90-10 | Compare inline and braced object configuration, duplicates, locations and emitted output. |
| 1 | 00-01 through 00-05, 10-01 | Restore scanner context and statement boundaries. Test keyword reuse and adjacent rules. |
| 2 | 15-01 through 15-02, 90-01 | Build core values and ordered commands. Check includes, symbol lifetimes and invalid redefinitions. |
| 3 | 16-01 through 16-13 | Translate selectors by protocol. Test field identity, widths and invalid combinations. |
| 4 | 20-01, 30-01 through 30-02, 40-01 | Preserve verdict targets, stateful parameters and reporting options. Check jump and return behavior. |
| 5 | 50-01 through 50-07 | Build matches and assignments. Check precedence, operand types and read/write order. |
| 6 | 60-01, 70-01 through 70-02, 80-01 through 80-02 | Implement NAT, miscellaneous statements and collections. Check range bounds, nested statements and unsupported operations. |
| 7 | 90-02 through 90-17 | Finish command and object construction, revisit 90-10, and verify scope, diagnostics and round trips. |

For each batch, compare every listed action with existing Python code.
Record the batch ID, source alternative, Python owner and test in PROGRESS.md.
Classify each as covered, missing, or C-only with a reason. Implement missing
behavior with positive and negative fixtures. Keep unresolved dependencies
open. Close a batch only after its tests exercise the modular path. Run the
full suite after each group. The estimate of 248 remaining semantics is
unverified until this comparison is complete.

Regenerate the source index from the repository root with
`.venv/bin/python tools/plan_semantics.py > doc/compiler/semantic-batches.md`.
Review changes to IDs before carrying forward completion records.

## Existing grammar audit

The initial identifier work is implemented. Resume with the grammar audit.
The following order is suggested for the next development session.

1. **Finish the block audit.** Compare each Bison production ending in
   `_block` with its Lark alternatives. Start with secmark and synproxy.
   Check inline, braced, add and create contexts where applicable. Record
   each mismatch with a minimal input and expected source production.
   Exit when each finding has a regression test or a documented exclusion.
2. **Triage the original examples.** Test socket level syntax in a match,
   assignment, typeof and describe. Check the scanner spelling of cgroup
   versus cgroupv2. Isolate burst without rate, option length assignment
   and each meter form in [TODO](TODO). Confirm expected acceptance before
   changing the grammar. Keep a negative neighbor for every positive case.
3. **Verify the AST contract.** Check source spans, identifier kind, scope
   and binding. Compare regular and anonymous chains. Reparse emitted text
   and compare meaningful fields. Run the corresponding suites in
   [source mapping](SOURCE-MAPPING.md).
4. **Close the handoff.** Run the full suite with skip reasons. Where
   available, compare fixtures using nft in check mode. Reconcile the
   vendored source checksum before regenerating coverage. Update PROGRESS.md
   with the commit, commands, results and remaining examples.

Keep editor completion and highlighting findings separate from parser
results. A parser fixture cannot verify behavior in another repository.

## Port all Bison semantic actions to the modular grammar

**Open task.** Cover the entire semantic layer of [parser_bison.y](doc/parser_bison.y).
The estimate of roughly 348 items is provisional. Count productions,
alternatives and actions separately. The historical 486 headers count
productions only. Use the [grammar provenance](REFERENCES.md) and
[module map](SOURCE-MAPPING.md) when reviewing each family.

1. **Establish the inventory.** Pin both source revisions or digests.
   Between the two %% delimiters, identify each production, alternative,
   mid-rule and final action. Account for nested C blocks, comments and
   quoted braces. Track implicit value propagation and scanner-only actions
   separately. Reconcile the resulting totals with the estimate.
2. **Build a parallel parser for comparison.** Assemble the twelve numbered
   modules in dependency order. Check token conflicts, start rules and
   keyword_contexts.json usage. Verify packaged resources in an installed
   build. Keep the existing entry point available during comparison.
3. **Port behavior in batches.** Start with the block audit, then work
   through lexical context, declarations, expressions, statements, sets and
   commands. Reuse tested Python equivalents. For each row record source
   line, alternative, action position, observable effect, Lark rule, Python
   owner, test and status. Explain C-specific lifetime operations separately.
4. **Prove parity.** Compare valid and invalid fixtures for AST values,
   locations, scope, diagnostics and emitted round trips. Exercise downstream
   IR and graph tests where affected. Use native check mode when available.
   Document intentional differences and investigate unexpected ones.
5. **Switch only after review.** Require every row to have a tested
   implementation or a reviewed explanation of why no Python behavior is
   needed. Resolve remaining gaps, run the full suite against the modular
   parser and publish counts with the source digests and skip reasons.
