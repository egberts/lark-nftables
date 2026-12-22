# Original request

From “Add two-pass AST identifier collection”, 2026-12-14 (UTC).

study doc/ subdirectory.  Notice that it creates an AST and a CST.   Now, I am about to descend into the DAG and DDA.  But first, we need to do a 2-pass of AST to compile a list of all 'IDENTIFIER' (table, chain, set, map, flowtable ...)

Better  yet, subsume this ChatGPT thread, recap summary into doc/compiler/ subdirectory:

[https://chatgpt.com/share/6b1f3bd3-b6b4-83ea-86fb-4ab455c428da?ogimg=plain](https://chatgpt.com/share/6b1f3bd3-b6b4-83ea-86fb-4ab455c428da?ogimg=plain)

## Resume here

The two passes exist. See PROGRESS.md for the current baseline and
doc/IMPLEMENTATION-PLAN.md for the remaining audit. The notes below predate
this handoff. Treat each example as a reproducer to investigate.

## Original working notes

Primary_expr
- In socket_expr, 'level' is missing after 'cgroupv2'/'cgroup'

primary_stmt_expr
- In socket_expr, 'level' is missing after 'cgroupv2'/'cgroup'

        ip option ra length 15 set $VAR

       add limit T L burst oopsie  # burst cannot be defined without 'rate'
add rule T C tcp flags syn tcp dport ssh meter flood { type ipv4_addr;  flags dynamic; timeout 10s; size 128000; }
add rule ip filter INPUT tcp dport 80 meter http1 { tcp dport . ip saddr limit rate over 200/second } counter drop

# Consider re-merge back to 'master'

Only a human can perform this merge at a suitable time junction of zero conflict between Github web and ChatGPT app:

    git fetch origin
    git switch master
    git pull --ff-only origin master
    git merge origin/consolidate-python-project
    git push origin master
    gh repo edit --default-branch master
