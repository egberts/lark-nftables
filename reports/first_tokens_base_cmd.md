# nftables base_cmd and top-level first tokens

Extracted from `doc/nftables-tokens-first-level.dot` (Bison 3.8.2 graph, 2518 states, 19094 edges).

Dispatcher state: **1**

```text
0 $accept: input • "end of file"
2 input: input • line
```

## Literal first tokens

| Token | Destination state | First kernel item |
| --- | ---: | --- |
| `end of file` | 2 | `0 $accept: input "end of file" •` |
| `newline` | 4 | `3 stmt_separator: "newline" •` |
| `semicolon` | 5 | `4 stmt_separator: "semicolon" •` |
| `include` | 6 | `63 common_block: "include" • "quoted string" stmt_separator` |
| `define` | 7 | `64 common_block: "define" • identifier '=' initializer_expr stmt_separator` |
| `redefine` | 8 | `65 common_block: "redefine" • identifier '=' initializer_expr stmt_separator` |
| `undefine` | 9 | `66 common_block: "undefine" • identifier stmt_separator` |
| `synproxy` | 10 | `110 add_cmd: "synproxy" • obj_spec synproxy_obj synproxy_config close_scope_synproxy` |
| `table` | 11 | `88 add_cmd: "table" • table_spec` |
| `chain` | 12 | `90 add_cmd: "chain" • chain_spec` |
| `rule` | 13 | `92 add_cmd: "rule" • rule_position rule` |
| `set` | 14 | `94 add_cmd: "set" • set_spec set_block_alloc '{' set_block '}'` |
| `element` | 15 | `96 add_cmd: "element" • set_spec set_block_expr` |
| `map` | 16 | `95 add_cmd: "map" • set_spec map_block_alloc '{' map_block '}'` |
| `flowtable` | 17 | `97 add_cmd: "flowtable" • flowtable_spec flowtable_block_alloc '{' flowtable_block '}'` |
| `inet` | 18 | `466 family_spec_explicit: "inet" •` |
| `netdev` | 19 | `469 family_spec_explicit: "netdev" •` |
| `add` | 20 | `73 base_cmd: "add" • add_cmd` |
| `replace` | 21 | `74 base_cmd: "replace" • replace_cmd` |
| `create` | 22 | `75 base_cmd: "create" • create_cmd` |
| `insert` | 23 | `76 base_cmd: "insert" • insert_cmd` |
| `delete` | 24 | `77 base_cmd: "delete" • delete_cmd` |
| `get` | 25 | `78 base_cmd: "get" • get_cmd` |
| `list` | 26 | `79 base_cmd: "list" • list_cmd close_scope_list` |
| `reset` | 27 | `80 base_cmd: "reset" • reset_cmd close_scope_reset` |
| `flush` | 28 | `81 base_cmd: "flush" • flush_cmd` |
| `rename` | 29 | `82 base_cmd: "rename" • rename_cmd` |
| `describe` | 30 | `86 base_cmd: "describe" • describe_cmd` |
| `import` | 31 | `83 base_cmd: "import" • import_cmd close_scope_import` |
| `export` | 32 | `84 base_cmd: "export" • export_cmd close_scope_export` |
| `destroy` | 33 | `87 base_cmd: "destroy" • destroy_cmd close_scope_destroy` |
| `monitor` | 34 | `85 base_cmd: "monitor" • monitor_cmd close_scope_monitor` |
| `bridge` | 35 | `468 family_spec_explicit: "bridge" •` |
| `arp` | 36 | `467 family_spec_explicit: "arp" • close_scope_arp` |
| `ip` | 37 | `464 family_spec_explicit: "ip" • close_scope_ip` |
| `ip6` | 38 | `465 family_spec_explicit: "ip6" • close_scope_ip6` |
| `ct` | 39 | `103 add_cmd: "ct" • "helper" obj_spec ct_obj_alloc '{' ct_helper_block '}' close_scope_ct` |
| `counter` | 40 | `98 add_cmd: "counter" • obj_spec close_scope_counter` |
| `tunnel` | 41 | `112 add_cmd: "tunnel" • obj_spec tunnel_obj '{' tunnel_block '}' close_scope_tunnel` |
| `limit` | 42 | `106 add_cmd: "limit" • obj_spec limit_obj limit_config close_scope_limit` |
| `quota` | 43 | `101 add_cmd: "quota" • obj_spec quota_obj quota_config close_scope_quota` |
| `secmark` | 44 | `108 add_cmd: "secmark" • obj_spec secmark_obj secmark_config close_scope_secmark` |

## Identifier lookaheads

The empty `family_spec` production is reduced on these lookaheads, which is what makes an arbitrary identifier a legal line start:

- `1R462`: `string`, `last`

## Nonterminal edges

- `stmt_separator` -> state 45 (`69 line: stmt_separator •`)
- `common_block` -> state 46 (`68 line: common_block •`)
- `line` -> state 47 (`2 input: input line •`)
- `base_cmd` -> state 48 (`70 line: base_cmd • stmt_separator`)
- `add_cmd` -> state 49 (`72 base_cmd: add_cmd •`)
- `family_spec` -> state 50 (`470 table_spec: family_spec • identifier`)
- `family_spec_explicit` -> state 51 (`463 family_spec: family_spec_explicit •`)
- `table_spec` -> state 52 (`472 chain_spec: table_spec • identifier`)
- `chain_spec` -> state 53 (`487 rule_position: chain_spec •`)
- `rule_position` -> state 54 (`93 add_cmd: rule_position • rule`)

## Runtime check

`nftables_lark/first_tokens.py` matches this state.

## Open task — Bison semantic actions

For each affected command starter, compare constructed command kinds, object targets and source spans after the action port.

See the [semantic port plan](../doc/IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
