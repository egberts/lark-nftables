# nftables rule first tokens

Bison's `rule` nonterminal has **99 first tokens** in `doc/nftables-tokens-first-level.dot`.
The grammar path in `doc/parser_bison.y` is `rule → rule_alloc → stmt_list → stmt`.
The plural `rules` is a command keyword in this grammar.

## Bison entry states

The direct states agree on the rule first-token set. Block states also
shift tokens for their enclosing syntax, which are listed separately.

| State | Rule destination | Entry item | Context-only tokens |
| ---: | ---: | --- | --- |
| 54 | 361 | `93 add_cmd: rule_position • rule` | — |
| 66 | 437 | `92 add_cmd: "rule" rule_position • rule` | — |
| 447 | 1114 | `114 replace_cmd: "rule" ruleid_spec • rule` | — |
| 464 | 1132 | `134 insert_cmd: "rule" rule_position • rule` | — |
| 1519 | 1823 | `291            \| chain_block • rule stmt_separator` | `'}'`, `comment`, `define`, `devices`, `flags`, `include`, `newline`, `policy`, `redefine`, `semicolon`, `type`, `undefine` |
| 1709 | 1990 | `296               \| subchain_block • rule stmt_separator` | `'}'`, `newline`, `semicolon` |
| 1862 | 1823 | `291            \| chain_block • rule stmt_separator` | `'}'`, `comment`, `define`, `devices`, `flags`, `include`, `newline`, `policy`, `redefine`, `semicolon`, `type`, `undefine` |
| 1875 | 1823 | `291            \| chain_block • rule stmt_separator` | `'}'`, `comment`, `define`, `devices`, `flags`, `include`, `newline`, `policy`, `redefine`, `semicolon`, `type`, `undefine` |
| 2377 | 1823 | `291            \| chain_block • rule stmt_separator` | `'}'`, `comment`, `define`, `devices`, `flags`, `include`, `newline`, `policy`, `redefine`, `semicolon`, `type`, `undefine` |

## Rule first tokens

Shift destinations in direct entry state 54.

| Token | Destination state | First kernel item |
| --- | ---: | --- |
| `@` | 158 | `1183 payload_raw_expr: "@" • payload_base_spec "comma" "number" "comma" payload_raw_len close_scope_at` |
| `fib` | 159 | `809 fib_expr: "fib" • fib_tuple fib_result close_scope_fib` |
| `socket` | 160 | `1082 socket_expr: "socket" • socket_key close_scope_socket` |
| `tproxy` | 327 | `649 tproxy_stmt: "tproxy" • "to" stmt_expr` |
| `osf` | 161 | `821 osf_expr: "osf" • osf_ttl "version" close_scope_osf` |
| `synproxy` | 328 | `505 objref_stmt_synproxy: "synproxy" • "name" stmt_expr close_scope_synproxy` |
| `set` | 329 | `774 set_stmt: "set" • set_stmt_op set_elem_expr_stmt set_ref_expr` |
| `add` | 330 | `777 set_stmt_op: "add" •` |
| `update` | 331 | `778 set_stmt_op: "update" •` |
| `delete` | 332 | `779 set_stmt_op: "delete" •` |
| `reset` | 333 | `1326 optstrip_stmt: "reset" • "tcp" "option" tcp_hdr_option_type close_scope_tcp` |
| `accept` | 334 | `1028 verdict_expr: "accept" •` |
| `drop` | 335 | `1029 verdict_expr: "drop" •` |
| `continue` | 336 | `1030 verdict_expr: "continue" •` |
| `jump` | 337 | `545 chain_stmt_type: "jump" •` |
| `goto` | 338 | `546 chain_stmt_type: "goto" •` |
| `return` | 339 | `1033 verdict_expr: "return" •` |
| `flow` | 340 | `1080 meta_stmt: "flow" • "offload" "@" string close_scope_at` |
| `meter` | 341 | `782 meter_stmt: "meter" • identifier '{' meter_key_expr stmt '}'` |
| `number` | 162 | `791 integer_expr: "number" •` |
| `string` | 163 | `456 string: "string" •` |
| `quoted string` | 164 | `457 string: "quoted string" •` |
| `string with a trailing asterisk` | 165 | `458 string: "string with a trailing asterisk" •` |
| `th` | 166 | `1424 th_hdr_expr: "th" • th_hdr_field close_scope_th` |
| `ether` | 167 | `1188 eth_hdr_expr: "ether" • eth_hdr_field close_scope_eth` |
| `vlan` | 168 | `1192 vlan_hdr_expr: "vlan" • vlan_hdr_field close_scope_vlan` |
| `arp` | 169 | `1198 arp_hdr_expr: "arp" • arp_hdr_field close_scope_arp` |
| `ip` | 170 | `1208 ip_hdr_expr: "ip" • ip_hdr_field close_scope_ip` |
| `icmp` | 171 | `1232 icmp_hdr_expr: "icmp" • icmp_hdr_field close_scope_icmp` |
| `igmp` | 172 | `1240 igmp_hdr_expr: "igmp" • igmp_hdr_field close_scope_igmp` |
| `ip6` | 173 | `1245 ip6_hdr_expr: "ip6" • ip6_hdr_field close_scope_ip6` |
| `icmpv6` | 174 | `1255 icmp6_hdr_expr: "icmpv6" • icmp6_hdr_field close_scope_icmp` |
| `ah` | 175 | `1266 auth_hdr_expr: "ah" • auth_hdr_field close_scope_ah` |
| `esp` | 176 | `1272 esp_hdr_expr: "esp" • esp_hdr_field close_scope_esp` |
| `comp` | 177 | `1275 comp_hdr_expr: "comp" • comp_hdr_field close_scope_comp` |
| `udp` | 178 | `1279 udp_hdr_expr: "udp" • udp_hdr_field close_scope_udp` |
| `udplite` | 179 | `1284 udplite_hdr_expr: "udplite" • udplite_hdr_field close_scope_udplite` |
| `tcp` | 180 | `1289 tcp_hdr_expr: "tcp" • tcp_hdr_field` |
| `dccp` | 181 | `1367 dccp_hdr_expr: "dccp" • dccp_hdr_field close_scope_dccp` |
| `vxlan` | 182 | `1312 vxlan_hdr_expr: "vxlan" • vxlan_hdr_field` |
| `gre` | 183 | `1320 gre_hdr_expr: "gre" • gre_hdr_field close_scope_gre` |
| `gretap` | 184 | `1325 gretap_hdr_expr: "gretap" • close_scope_gre inner_expr` |
| `geneve` | 185 | `1316 geneve_hdr_expr: "geneve" • geneve_hdr_field` |
| `sctp` | 186 | `1418 sctp_hdr_expr: "sctp" • sctp_hdr_field close_scope_sctp` |
| `rt` | 187 | `1110 rt_expr: "rt" • rt_key close_scope_rt` |
| `rt0` | 188 | `1443 rt0_hdr_expr: "rt0" • rt0_hdr_field close_scope_rt` |
| `rt2` | 189 | `1445 rt2_hdr_expr: "rt2" • rt2_hdr_field close_scope_rt` |
| `srh` | 190 | `1447 rt4_hdr_expr: "srh" • rt4_hdr_field close_scope_rt` |
| `hbh` | 191 | `1435 hbh_hdr_expr: "hbh" • hbh_hdr_field close_scope_hbh` |
| `frag` | 192 | `1452 frag_hdr_expr: "frag" • frag_hdr_field close_scope_frag` |
| `dst` | 193 | `1459 dst_hdr_expr: "dst" • dst_hdr_field close_scope_dst` |
| `mh` | 194 | `1462 mh_hdr_expr: "mh" • mh_hdr_field close_scope_mh` |
| `meta` | 342 | `1036 meta_expr: "meta" • meta_key close_scope_meta` |
| `mark` | 196 | `1055 meta_key_unqualified: "mark" •` |
| `iif` | 197 | `1056 meta_key_unqualified: "iif" •` |
| `iifname` | 198 | `1057 meta_key_unqualified: "iifname" •` |
| `iiftype` | 199 | `1058 meta_key_unqualified: "iiftype" •` |
| `oif` | 200 | `1059 meta_key_unqualified: "oif" •` |
| `oifname` | 201 | `1060 meta_key_unqualified: "oifname" •` |
| `oiftype` | 202 | `1061 meta_key_unqualified: "oiftype" •` |
| `skuid` | 203 | `1062 meta_key_unqualified: "skuid" •` |
| `skgid` | 204 | `1063 meta_key_unqualified: "skgid" •` |
| `nftrace` | 205 | `1064 meta_key_unqualified: "nftrace" •` |
| `rtclassid` | 206 | `1065 meta_key_unqualified: "rtclassid" •` |
| `ibrname` | 207 | `1066 meta_key_unqualified: "ibrname" •` |
| `obrname` | 208 | `1067 meta_key_unqualified: "obrname" •` |
| `pkttype` | 209 | `1068 meta_key_unqualified: "pkttype" •` |
| `cpu` | 210 | `1069 meta_key_unqualified: "cpu" •` |
| `iifgroup` | 211 | `1070 meta_key_unqualified: "iifgroup" •` |
| `oifgroup` | 212 | `1071 meta_key_unqualified: "oifgroup" •` |
| `cgroup` | 213 | `1072 meta_key_unqualified: "cgroup" •` |
| `time` | 214 | `1074 meta_key_unqualified: "time" •` |
| `ct` | 343 | `507 objref_stmt_ct: "ct" • "timeout" "set" stmt_expr close_scope_ct` |
| `counter` | 344 | `502 objref_stmt_counter: "counter" • "name" stmt_expr close_scope_counter` |
| `last` | 345 | `571 last_stmt_alloc: "last" •` |
| `tunnel` | 346 | `506 objref_stmt_tunnel: "tunnel" • "name" stmt_expr close_scope_tunnel` |
| `log` | 347 | `578 log_stmt_alloc: "log" •` |
| `limit` | 348 | `503 objref_stmt_limit: "limit" • "name" stmt_expr close_scope_limit` |
| `quota` | 349 | `504 objref_stmt_quota: "quota" • "name" stmt_expr close_scope_quota` |
| `hour` | 217 | `1076 meta_key_unqualified: "hour" •` |
| `day` | 218 | `1075 meta_key_unqualified: "day" •` |
| `reject` | 350 | `635 reject_stmt_alloc: "reject" •` |
| `snat` | 351 | `647 nat_stmt_alloc: "snat" •` |
| `dnat` | 352 | `648 nat_stmt_alloc: "dnat" •` |
| `masquerade` | 353 | `726 masq_stmt_alloc: "masquerade" •` |
| `redirect` | 354 | `732 redir_stmt_alloc: "redirect" •` |
| `queue` | 355 | `748 queue_stmt: "queue" • "to" queue_stmt_expr close_scope_queue` |
| `dup` | 356 | `738 dup_stmt: "dup" • "to" stmt_expr` |
| `fwd` | 357 | `740 fwd_stmt: "fwd" • "to" stmt_expr` |
| `numgen` | 219 | `1094 numgen_expr: "numgen" • numgen_type "mod" "number" offset_opt close_scope_numgen` |
| `jhash` | 220 | `1105 hash_expr: "jhash" • expr "mod" "number" "seed" "number" offset_opt close_scope_hash` |
| `symhash` | 221 | `1107 hash_expr: "symhash" • "mod" "number" offset_opt close_scope_hash` |
| `notrack` | 358 | `1079 meta_stmt: "notrack" •` |
| `exthdr` | 222 | `1468 exthdr_exists_expr: "exthdr" • exthdr_key` |
| `ipsec` | 223 | `1073 meta_key_unqualified: "ipsec" • close_scope_ipsec` |
| `xt` | 359 | `544 xt_stmt: "xt" • "string" string` |
| `'{'` | 360 | `846 set_expr: '{' • set_list_expr '}'` |
| `'('` | 224 | `808 primary_expr: '(' • basic_expr ')'` |
| `'$'` | 225 | `785 variable_expr: '$' • identifier` |

## Open task — Bison semantic actions

For each affected rule starter, compare statement kinds, operand values and action order in ordinary and anonymous chains.

See the [semantic port plan](../doc/IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
