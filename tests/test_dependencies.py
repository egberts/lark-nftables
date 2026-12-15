from nftables_lark import analyze_dependencies, emit, parse


def test_pass6_tracks_rule_references_and_typed_object_map_values():
    doc = parse("""define HITS = seen
table inet t {
    set ports { type inet_service; }
    map counters { type inet_service : counter; }
    counter seen { }
    chain c { tcp dport @ports counter name $HITS; }
}
add element inet t counters { 443 : $HITS }
table ip t { counter seen { } }
""", source_name="rules.nft")
    before = emit(doc)
    result = analyze_dependencies(doc)
    subjects = {item.id: item for item in result.subjects}
    assert not result.cycles
    actual = {(subjects[ref.source].kind, ref.role, subjects[ref.target].name, ref.span.line)
              for ref in result.dependencies}
    assert actual == {
        ("chain", "contains-rule", None, 6),
        ("rule", "collection", "ports", 6),
        ("rule", "object", "seen", 6),
        ("rule", "variable", "HITS", 6),
        ("map", "map-value", "seen", 8),
        ("map", "variable", "HITS", 8),
    }
    assert all(subjects[ref.target].table == ("inet", "t") for ref in result.dependencies
               if subjects[ref.target].kind == "counter")
    assert emit(doc) == before


def test_pass6_finds_cycles_through_verdict_maps_and_anonymous_regular_chains():
    result = analyze_dependencies(parse("""table inet t {
    chain begin { jump next; }
    chain next { tcp dport vmap @choices; }
    map choices { type inet_service : verdict; elements = { 443 : goto begin }; }
    chain loop { jump { goto loop; }; }
}
table ip t { chain begin { return; } }
""", source_name="loops.nft"))
    assert len(result.cycles) == 2
    first, second = result.cycles
    assert [edge.role for edge in first] == ["contains-rule", "jump", "contains-rule", "map-reference", "goto"]
    assert [edge.span.line for edge in first] == [2, 2, 3, 3, 4]
    assert [edge.role for edge in second] == ["contains-rule", "jump", "contains-rule", "goto"]
    for path in result.cycles:
        assert path[0].source == path[-1].target
        assert all(edge.span.source_name == "loops.nft" for edge in path)
