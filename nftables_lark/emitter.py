"""Canonical emitter for the subset represented by ast.py."""
from .ast import Document


def _rule(tokens):
    out = ""
    for token in tokens:
        if token == ",":
            out = out.rstrip() + ","
        elif token in ("==", "!=", "<", ">", "<=", ">="):
            out = out.rstrip() + f" {token} "
        else:
            out += (" " if out and not out.endswith((" ", ",")) else "") + token
    return out.strip()


def emit(document: Document) -> str:
    tables = []
    for table in document.tables:
        lines = [f"table {table.family} {table.name} {{"]
        for chain in table.chains:
            lines.append(f"    chain {chain.name} {{")
            for option in chain.options:
                lines.append("        " + " ".join(option.tokens) + ";")
            for rule in chain.rules:
                lines.append("        " + _rule(rule.tokens))
            lines.append("    }")
        for decl in table.sets:
            lines.append(f"    {decl.kind} {decl.name} {{")
            for option in decl.options:
                lines.append("        " + " ".join(option) + ";")
            lines.append("    }")
        lines.append("}")
        tables.append("\n".join(lines))
    return "\n\n".join(tables) + ("\n" if tables else "")
