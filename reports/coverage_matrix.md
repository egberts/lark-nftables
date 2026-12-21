# nftables grammar coverage matrix

Name-based comparison between the implemented Lark grammar and the reference grammar/scanner/Vim sources.  A match means the normalized spelling occurs in both sources; it does not prove production-level equivalence.

## Sources

| Source | Productions/rules | Terminals/tokens |
| --- | ---: | ---: |
| EBNF (`doc/nftables.ebnf`) | 433 | 359 |
| Bison (`doc/parser_bison.y`) | 486 | 398 |
| flex scanner (`doc/scanner.l`) | — | 398 |
| Lark (`nftables.lark`) | 308 | 271 |
| Vim syntax groups | — | 2883 |
| Vim upstream | — | https://github.com/egberts/vim-syntax-nftables |

## Coverage

| Reference | Kind | Matched by Lark | Reference total | Coverage |
| --- | --- | ---: | ---: | ---: |
| EBNF | production | 104 | 433 | 24.0% |
| Bison | production | 125 | 486 | 25.7% |
| EBNF | terminal | 178 | 359 | 49.6% |
| Bison | terminal | 190 | 398 | 47.7% |
| scanner | terminal | 190 | 398 | 47.7% |

## Implemented grammar size

- Lark rules: 308
- Lark terminals: 271
- Lark rules with an upstream name: 126
- Lark terminals with an upstream name: 191

## Largest upstream gaps

### EBNF productions missing from Lark (329)

`add_cmd`, `and_rhs_expr`, `and_stmt_expr`, `arp_hdr_expr`, `arp_hdr_field`, `auth_hdr_expr`, `auth_hdr_field`, `base_cmd`, `basehook_device_name`, `basic_rhs_expr`, `basic_stmt_expr`, `boolean_expr`, `boolean_keys`, `chain_block_alloc`, `chain_expr`, `chain_identifier`, `chain_or_id_spec`, `chain_stmt_type`, `chainid_spec`, `close_scope_ah`, `close_scope_arp`, `close_scope_at`, `close_scope_comp`, `close_scope_counter`, `close_scope_ct`, `close_scope_dccp`, `close_scope_destroy`, `close_scope_dst`, `close_scope_dup`, `close_scope_esp`, `close_scope_eth`, `close_scope_export`, `close_scope_fib`, `close_scope_frag`, `close_scope_fwd`, `close_scope_gre`, `close_scope_hash`, `close_scope_hbh`, `close_scope_icmp`, `close_scope_igmp`, `close_scope_import`, `close_scope_ip`, `close_scope_ip6`, `close_scope_ipsec`, `close_scope_last`, `close_scope_limit`, `close_scope_list`, `close_scope_log`, `close_scope_meta`, `close_scope_mh`, `close_scope_monitor`, `close_scope_nat`, `close_scope_numgen`, `close_scope_osf`, `close_scope_policy`, `close_scope_queue`, `close_scope_quota`, `close_scope_reject`, `close_scope_reset`, `close_scope_rt`, `close_scope_sctp`, `close_scope_sctp_chunk`, `close_scope_secmark`, `close_scope_socket`, `close_scope_synproxy`, `close_scope_tcp`, `close_scope_th`, `close_scope_tproxy`, `close_scope_type`, `close_scope_udp`, `close_scope_udplite`, `close_scope_vlan`, `close_scope_xt`, `comment_spec`, `comp_hdr_expr`, `comp_hdr_field`, `concat_rhs_expr`, `concat_stmt_expr`, `counter_block`, `counter_obj`

… 249 more (see JSON/CSV).

### Bison rules missing from Lark (361)

`add_cmd`, `and_rhs_expr`, `and_stmt_expr`, `arp_hdr_expr`, `arp_hdr_field`, `auth_hdr_expr`, `auth_hdr_field`, `base_cmd`, `basehook_device_name`, `basic_rhs_expr`, `basic_stmt_expr`, `boolean_expr`, `boolean_keys`, `bytes_unit`, `chain_block_alloc`, `chain_expr`, `chain_identifier`, `chain_or_id_spec`, `chain_stmt_type`, `chainid_spec`, `close_scope_ah`, `close_scope_arp`, `close_scope_at`, `close_scope_comp`, `close_scope_counter`, `close_scope_ct`, `close_scope_dccp`, `close_scope_destroy`, `close_scope_dst`, `close_scope_dup`, `close_scope_esp`, `close_scope_eth`, `close_scope_export`, `close_scope_fib`, `close_scope_frag`, `close_scope_fwd`, `close_scope_gre`, `close_scope_hash`, `close_scope_hbh`, `close_scope_icmp`, `close_scope_igmp`, `close_scope_import`, `close_scope_ip`, `close_scope_ip6`, `close_scope_ipsec`, `close_scope_last`, `close_scope_limit`, `close_scope_list`, `close_scope_log`, `close_scope_meta`, `close_scope_mh`, `close_scope_monitor`, `close_scope_nat`, `close_scope_numgen`, `close_scope_osf`, `close_scope_policy`, `close_scope_queue`, `close_scope_quota`, `close_scope_rate`, `close_scope_reject`, `close_scope_reset`, `close_scope_rt`, `close_scope_sctp`, `close_scope_sctp_chunk`, `close_scope_secmark`, `close_scope_socket`, `close_scope_synproxy`, `close_scope_tcp`, `close_scope_th`, `close_scope_tproxy`, `close_scope_tunnel`, `close_scope_type`, `close_scope_udp`, `close_scope_udplite`, `close_scope_vlan`, `close_scope_xt`, `comment_spec`, `comp_hdr_expr`, `comp_hdr_field`, `concat_rhs_expr`

… 281 more (see JSON/CSV).

### EBNF terminals missing from Lark (181)

`a_rwnd`, `abort`, `ackseq`, `addr`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `avgpkt`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `checksum`, `chunk`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `cpi`, `cpu`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `day`, `dei`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `eol`, `error`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `hbh`, `hdrlength`, `heartbeat`, `heartbeat_ack`, `hlen`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibriport`, `icmpx`, `identifier`, `iif`, `iifgroup`, `iifname`, `iiftype`, `in`, `inc`, `init`, `init_ack`, `init_tag`, `init_tsn`, `interval`, `ipsec`, `label`, `last_ent`, `left`, `length`, `ll_hdr`, `lowest_tsn`, `lsrr`, `mark`, `masquerade`

… 101 more (see JSON/CSV).

### Bison tokens missing from Lark (208)

`a_rwnd`, `abort`, `ackseq`, `addr`, `alert`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `audit`, `avgpkt`, `brifhwaddr`, `broute`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `check`, `checksum`, `chunk`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `cpi`, `cpu`, `crit`, `crlf`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `day`, `debug_token`, `dei`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `emerg`, `eol`, `err`, `error`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `filter`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `hbh`, `hdrlength`, `heartbeat`, `heartbeat_ack`, `hlen`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibrpvid`, `ibrvproto`, `icmpx`, `iif`, `iifgroup`, `iifkind`, `iifname`, `iiftype`, `in`, `inc`, `info`, `init`, `init_ack`

… 128 more (see JSON/CSV).

### scanner tokens missing from Lark (208)

`a_rwnd`, `abort`, `ackseq`, `addr`, `alert`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `audit`, `avgpkt`, `brifhwaddr`, `broute`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `check`, `checksum`, `chunk`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `cpi`, `cpu`, `crit`, `crlf`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `day`, `debug_token`, `dei`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `emerg`, `eol`, `err`, `error`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `filter`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `hbh`, `hdrlength`, `heartbeat`, `heartbeat_ack`, `hlen`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibrpvid`, `ibrvproto`, `icmpx`, `iif`, `iifgroup`, `iifkind`, `iifname`, `iiftype`, `in`, `inc`, `info`, `init`, `init_ack`

… 128 more (see JSON/CSV).

## Vim reference

- Upstream: https://github.com/egberts/vim-syntax-nftables
- Local clone: /home/wolfe/work/chatgpt/lark-nftables/doc/developer-notes/vim-syntax-nftables/syntax/nftables
- Syntax groups discovered: 2883
- Group names with a matching Lark rule/terminal: 2
- Group names without a direct name match: 2870

The Vim syntax file is a hand-written LL(1)-style state machine with distinct groups for the same production in different contexts.  Name matches are therefore a lower bound and are reported as a supplementary reference, not a target metric.
