# Implementation plan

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
