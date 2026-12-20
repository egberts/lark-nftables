# nftables grammar coverage matrix

Name-based comparison between the implemented Lark grammar and the reference grammar/scanner/Vim sources.  A match means the normalized spelling occurs in both sources; it does not prove production-level equivalence.

## Sources

| Source | Productions/rules | Terminals/tokens |
| --- | ---: | ---: |
| EBNF (`doc/nftables.ebnf`) | 433 | 359 |
| Bison (`doc/parser_bison.y`) | 486 | 398 |
| flex scanner (`doc/scanner.l`) | — | 398 |
| Lark (`nftables.lark`) | 184 | 177 |
| Vim syntax groups | — | 2810 |
| Vim upstream | — | https://github.com/egberts/vim-syntax-nftables |

## Coverage

| Reference | Kind | Matched by Lark | Reference total | Coverage |
| --- | --- | ---: | ---: | ---: |
| EBNF | production | 75 | 433 | 17.3% |
| Bison | production | 86 | 486 | 17.7% |
| EBNF | terminal | 154 | 359 | 42.9% |
| Bison | terminal | 155 | 398 | 38.9% |
| scanner | terminal | 155 | 398 | 38.9% |

## Implemented grammar size

- Lark rules: 184
- Lark terminals: 177
- Lark rules with an upstream name: 86
- Lark terminals with an upstream name: 156

## Largest upstream gaps

### EBNF productions missing from Lark (358)

`add_cmd`, `and_rhs_expr`, `and_stmt_expr`, `arp_hdr_expr`, `arp_hdr_field`, `auth_hdr_expr`, `auth_hdr_field`, `base_cmd`, `basehook_device_name`, `basehook_spec`, `basic_rhs_expr`, `basic_stmt_expr`, `boolean_expr`, `boolean_keys`, `chain_block_alloc`, `chain_expr`, `chain_identifier`, `chain_or_id_spec`, `chain_stmt_type`, `chainid_spec`, `close_scope_ah`, `close_scope_arp`, `close_scope_at`, `close_scope_comp`, `close_scope_counter`, `close_scope_ct`, `close_scope_dccp`, `close_scope_destroy`, `close_scope_dst`, `close_scope_dup`, `close_scope_esp`, `close_scope_eth`, `close_scope_export`, `close_scope_fib`, `close_scope_frag`, `close_scope_fwd`, `close_scope_gre`, `close_scope_hash`, `close_scope_hbh`, `close_scope_icmp`, `close_scope_igmp`, `close_scope_import`, `close_scope_ip`, `close_scope_ip6`, `close_scope_ipsec`, `close_scope_last`, `close_scope_limit`, `close_scope_list`, `close_scope_log`, `close_scope_meta`, `close_scope_mh`, `close_scope_monitor`, `close_scope_nat`, `close_scope_numgen`, `close_scope_osf`, `close_scope_policy`, `close_scope_queue`, `close_scope_quota`, `close_scope_reject`, `close_scope_reset`, `close_scope_rt`, `close_scope_sctp`, `close_scope_sctp_chunk`, `close_scope_secmark`, `close_scope_socket`, `close_scope_synproxy`, `close_scope_tcp`, `close_scope_th`, `close_scope_tproxy`, `close_scope_type`, `close_scope_udp`, `close_scope_udplite`, `close_scope_vlan`, `close_scope_xt`, `comment_spec`, `common_block`, `comp_hdr_expr`, `comp_hdr_field`, `concat_rhs_expr`, `concat_stmt_expr`

… 278 more (see JSON/CSV).

### Bison rules missing from Lark (400)

`add_cmd`, `and_rhs_expr`, `and_stmt_expr`, `arp_hdr_expr`, `arp_hdr_field`, `auth_hdr_expr`, `auth_hdr_field`, `base_cmd`, `basehook_device_name`, `basehook_spec`, `basic_rhs_expr`, `basic_stmt_expr`, `boolean_expr`, `boolean_keys`, `bytes_unit`, `chain_block_alloc`, `chain_expr`, `chain_identifier`, `chain_or_id_spec`, `chain_stmt_type`, `chainid_spec`, `close_scope_ah`, `close_scope_arp`, `close_scope_at`, `close_scope_comp`, `close_scope_counter`, `close_scope_ct`, `close_scope_dccp`, `close_scope_destroy`, `close_scope_dst`, `close_scope_dup`, `close_scope_esp`, `close_scope_eth`, `close_scope_export`, `close_scope_fib`, `close_scope_frag`, `close_scope_fwd`, `close_scope_gre`, `close_scope_hash`, `close_scope_hbh`, `close_scope_icmp`, `close_scope_igmp`, `close_scope_import`, `close_scope_ip`, `close_scope_ip6`, `close_scope_ipsec`, `close_scope_last`, `close_scope_limit`, `close_scope_list`, `close_scope_log`, `close_scope_meta`, `close_scope_mh`, `close_scope_monitor`, `close_scope_nat`, `close_scope_numgen`, `close_scope_osf`, `close_scope_policy`, `close_scope_queue`, `close_scope_quota`, `close_scope_rate`, `close_scope_reject`, `close_scope_reset`, `close_scope_rt`, `close_scope_sctp`, `close_scope_sctp_chunk`, `close_scope_secmark`, `close_scope_socket`, `close_scope_synproxy`, `close_scope_tcp`, `close_scope_th`, `close_scope_tproxy`, `close_scope_tunnel`, `close_scope_type`, `close_scope_udp`, `close_scope_udplite`, `close_scope_vlan`, `close_scope_xt`, `comment_spec`, `common_block`, `comp_hdr_expr`

… 320 more (see JSON/CSV).

### EBNF terminals missing from Lark (205)

`a_rwnd`, `abort`, `ackseq`, `addr`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `avgpkt`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `checksum`, `chunk`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `cpi`, `cpu`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `data`, `day`, `dei`, `device`, `direction`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `eol`, `error`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `handle`, `hbh`, `hdrlength`, `hdrversion`, `heartbeat`, `heartbeat_ack`, `helpers`, `hlen`, `hooks`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibriport`, `icmpx`, `id`, `identifier`, `iif`, `iifgroup`, `iifname`, `iiftype`, `in`, `inc`, `index`, `init`, `init_ack`, `init_tag`, `init_tsn`, `interval`, `ipsec`

… 125 more (see JSON/CSV).

### Bison tokens missing from Lark (243)

`a_rwnd`, `abort`, `ackseq`, `addr`, `alert`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `audit`, `avgpkt`, `brifhwaddr`, `broute`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `check`, `checksum`, `chunk`, `class`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `counts`, `cpi`, `cpu`, `crit`, `crlf`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `data`, `day`, `debug_token`, `dei`, `device`, `direction`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `egress`, `emerg`, `eol`, `err`, `error`, `erspan`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `filter`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `gbp`, `handle`, `hbh`, `hdrlength`, `hdrversion`, `heartbeat`, `heartbeat_ack`, `helpers`, `hlen`, `hooks`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibrpvid`

… 163 more (see JSON/CSV).

### scanner tokens missing from Lark (243)

`a_rwnd`, `abort`, `ackseq`, `addr`, `alert`, `all`, `asconf`, `asconf_ack`, `asterisk_string`, `audit`, `avgpkt`, `brifhwaddr`, `broute`, `bypass`, `cfi`, `cgroup`, `cgroupv2`, `check`, `checksum`, `chunk`, `class`, `classid`, `code`, `cookie_ack`, `cookie_echo`, `counts`, `cpi`, `cpu`, `crit`, `crlf`, `csumcov`, `cum_tsn_ack`, `cwr`, `daddr`, `data`, `day`, `debug_token`, `dei`, `device`, `direction`, `doff`, `dscp`, `dst`, `dynamic`, `echo`, `ecn`, `ecne`, `egress`, `emerg`, `eol`, `err`, `error`, `erspan`, `event`, `exists`, `expiration`, `fanout`, `fastopen`, `filter`, `flowlabel`, `forward_tsn`, `frag`, `frag_off`, `fully_random`, `gateway`, `gbp`, `handle`, `hbh`, `hdrlength`, `hdrversion`, `heartbeat`, `heartbeat_ack`, `helpers`, `hlen`, `hooks`, `hoplimit`, `hour`, `htype`, `ibridgename`, `ibrpvid`

… 163 more (see JSON/CSV).

## Vim reference

- Upstream: https://github.com/egberts/vim-syntax-nftables
- Local clone: /home/wolfe/work/git/lark-nftables/vim-syntax-nftables/syntax/nftables
- Syntax groups discovered: 2810
- Group names with a matching Lark rule/terminal: 1
- Group names without a direct name match: 2798

The Vim syntax file is a hand-written LL(1)-style state machine with distinct groups for the same production in different contexts.  Name matches are therefore a lower bound and are reported as a supplementary reference, not a target metric.

## Open task — Bison semantic actions

Track semantic coverage separately by Bison alternative and action position. A matching production name alone cannot close an action.

See the [semantic port plan](../IMPLEMENTATION-PLAN.md#port-all-bison-semantic-actions-to-the-modular-grammar).
