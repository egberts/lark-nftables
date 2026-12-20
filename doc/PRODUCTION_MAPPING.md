# Bison-to-Lark production mapping (current subset)

The authoritative source is the Library `parser_bison.y` (nftables v1.1.7).
The inventory files record all 486 extracted Bison production headers. The
current Lark grammar intentionally implements only this first group:

| Bison production | Lark production | Current role |
|---|---|---|
| `input` | `input` | Command-file root |
| `line` | `line` | Top-level table declaration / newline |
| `stmt_separator` | `stmt` / newline handling | Rule and block separators (simplified) |
| `table_spec` | `table_spec` | Family and table name helper |
| `family_spec` | `family_spec` | Table family |
| `chain_spec` | `chain_spec` | Chain reference helper |
| `table_block` | `table_block` | Table contents |
| `chain_block` | `chain_block` | Chain contents |
| `rule` | `rule` | Rule token sequence |
| `stmt_list` | `stmt_list` | Rule statement sequence |
| `stmt` | `stmt` | Supported rule statement alternatives |
| `match_stmt` | `match_stmt` | Starter match form |
| `verdict_stmt` | `verdict_stmt` | Verdict statement |
| `relational_expr` | `relational_expr` | Relational / implicit equality match |
| `meta_expr` | `meta_expr` | Selected metadata keys |
| `payload_expr` | `payload_expr` | Selected payload headers |
| `set_block` | `set_block` | Starter set/map body |
| `set_option` | `set_option` | Type and flags declarations |
| `chain_policy` | `chain_policy` | Accept/drop policy |
| `chain_type` | `chain_type` | Filter/nat/route type |

Several rules are intentionally shaped for this subset and are not claimed to
be exact one-for-one translations. Bison helper productions that exist only to
run C semantic actions or change scanner start conditions are not represented
as syntax rules; their eventual Python equivalents belong in lexer, AST, or
semantic-analysis code.

## Open task — Bison semantic actions

Extend production mapping to individual alternatives and action positions. Keep separate rows when multiple Bison alternatives collapse into one Lark rule. Track scanner transitions even when the corresponding rule is omitted.

See the [semantic port plan](../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
