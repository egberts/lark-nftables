"""Shared traversal for directed graphs with source-located edges."""
from collections import defaultdict


def find_cycles(edges):
    """Find cycle witnesses by walking the directed edges with an explicit stack."""
    outgoing = defaultdict(dict)
    for edge in edges:
        outgoing[edge.source].setdefault(edge.target, edge)

    finished = set()
    for root in outgoing:
        if root in finished:
            continue
        active = {root: 0}
        stack = [(root, iter(outgoing[root].values()))]
        path = []
        while stack:
            subject, edges = stack[-1]
            edge = next(edges, None)
            if edge is None:
                stack.pop()
                active.pop(subject)
                finished.add(subject)
                if path:
                    path.pop()
            elif edge.target in active:
                yield (*path[active[edge.target]:], edge)
            elif edge.target not in finished:
                path.append(edge)
                active[edge.target] = len(path)
                stack.append((edge.target, iter(outgoing.get(edge.target, {}).values())))
