# Source mapping

Paths in the middle column are relative to `nftables_lark/`. Test names
are relative to `tests/`. Start with the row where behavior first diverges.

| Question | Implementation | Regression tests |
| --- | --- | --- |
| Which syntax is accepted? | parser.py, grammar/nftables.lark, first_tokens.py | test_parser.py, test_syntax_groups.py, test_first_tokens.py |
| Where did included text originate? | includes.py, ast.py | test_include.py |
| How are declarations, rules and spans built? | ast_builder.py, ast.py, identifier_syntax.py | test_table.py, test_parser.py |
| Which declaration does a use select? | precompile.py, context.py, datatypes.py, element_types.py | test_precompile.py |
| What type or constant does a rule use? | expression_types.py, constant_eval.py, rule_constants.py | test_expression_types.py, test_rule_constants.py |
| Which chains or objects are referenced? | rule_analysis.py, control_flow.py, dependencies.py | test_rule_analysis.py, test_control_flow.py, test_dependencies.py |
| How are rules lowered and simplified? | ir.py, lowering.py, optimization.py | test_lowering.py, test_optimization.py |
| Where does execution resume? | cfg.py, cfg_validation.py, execution_states.py | test_cfg.py |
| Which writes reach a read? | data_dependencies.py | test_data_dependencies.py |
| Which packets can reach an outcome? | packet_space.py, packet_predicates.py, packet_propagation.py | test_packet_space.py, test_packet_predicates.py, test_packet_propagation.py |
| Does emitted syntax survive a round trip? | emitter.py | test_corpus.py, test_nft_fidelity.py |

## Tracing a grammar discrepancy

Find the spelling in [scanner.l](scanner.l), follow its token into
[parser_bison.y](parser_bison.y), then search the
[loaded grammar](../nftables_lark/grammar/nftables.lark) for the production
and its callers. Check aliases before searching ast_builder.py. For a CLI
failure, reproduce through the same entry point. [test_cli.py](../tests/test_cli.py)
launches [main.py](../main.py), while Python module execution uses
[__main__.py](../nftables_lark/__main__.py). The checkout also has
[lark_nft](../lark_nft).

## Open task — Bison semantic actions

Use this proposed mapping to assign each Bison action to a Python owner. Paths are relative to nftables_lark/. The modules are under grammar/.

| Module group | Behavior to trace | Candidate implementation |
| --- | --- | --- |
| 00_lexical, keyword_contexts.json, 10_base | Context changes, token values, locations | parser.py, ast_builder.py |
| 15_expr_core, 16_expr_selectors | Operators, field selection, types | ast_builder.py, expression_types.py |
| 20_s1_verdict, 30_s2_stateful, 40_s3_report | Verdict targets, stateful options, logging | ast.py, ast_builder.py, control_flow.py |
| 50_s4_expr, 60_s5_nat, 70_s6_misc | Matches, assignments, translations and other statements | ast_builder.py, rule_analysis.py, lowering.py |
| 80_s7_sets, 90_s8_top | Collections, command order, declarations and scopes | element_types.py, includes.py, precompile.py |

For example, the input action at parser_bison.y lines 1070–1077 appends commands in source order and assigns locations. The recursive form in 90_s8_top.lark differs. Test two distinct commands and verify their order and spans.

See the [semantic port plan](IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
