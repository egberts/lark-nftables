"""Resolve native nft include directives without sharing parser state across files."""
from __future__ import annotations

from glob import escape, glob, has_magic
from pathlib import Path
import os
import stat

from lark import Tree
from lark.exceptions import UnexpectedInput

DEFAULT_MAX_INCLUDE_DEPTH = 16

# Lark starts for the scopes in which an included command file can contribute
# statements. Each start requires a complete, independently balanced fragment.
INCLUDE_BLOCKS = (
    "table_block", "chain_block", "set_block", "flowtable_block",
    "object_block", "ct_helper_block", "ct_timeout_block", "ct_expect_block",
    "connlimit_block", "secmark_block", "synproxy_block", "tunnel_block",
    "erspan_block", "vxlan_block", "geneve_block",
    "delete_chain_block", "delete_flowtable_block",
)


class IncludeError(ValueError):
    """An include could not be resolved or parsed in its enclosing scope."""


def _matching_paths(pattern: str, directories: tuple[Path, ...]):
    path = Path(pattern)
    relative_pattern = pattern
    if path.is_absolute():
        # Keep the absolute prefix outside the glob, just as for search roots.
        directories = (Path(path.anchor),)
        relative_pattern = pattern[len(path.anchor):]
    if has_magic(relative_pattern):
        for root in directories:
            for match in sorted(glob(os.path.join(escape(str(root)), relative_pattern))):
                candidate = Path(match)
                if not candidate.is_dir():
                    yield candidate
        return

    candidates = tuple(root / relative_pattern for root in directories)
    for candidate in candidates:
        try:
            candidate.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        yield candidate
        return
    tried = ", ".join(repr(str(candidate)) for candidate in candidates)
    raise FileNotFoundError(f"include file {pattern!r} was not found. Tried {tried}")


def _read_regular_file(path: Path) -> str:
    # Opening nonblocking and checking the descriptor avoids waiting on a FIFO
    # even if a pathname changes between the search and the open.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"include is not a regular file: {path}")
        with os.fdopen(descriptor, encoding="utf-8", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(descriptor)


class IncludeResolver:
    def __init__(self, parse_fragment, include_paths, max_depth):
        if max_depth < 0:
            raise ValueError("max_include_depth must be nonnegative")
        self.parse_fragment = parse_fragment
        self.include_paths = tuple(dict.fromkeys(Path(path).absolute() for path in include_paths)) or (Path.cwd(),)
        self.max_depth = max_depth

    def expand(self, tree: Tree, source_name: str | None) -> Tree:
        if source_name is None or source_name == "<stdin>":
            active = ()
        else:
            active = (Path(source_name).resolve(),)
        self._expand(tree, str(source_name) if source_name else "<stdin>", active, depth=0)
        return tree

    def _expand(self, node, source_name, active, depth):
        node.meta.source_name = source_name
        children = []
        for child in node.children:
            if isinstance(child, Tree):
                if child.data == "include_cmd":
                    for fragment in self._fragments(child, node.data, source_name, active, depth):
                        children.extend(fragment.children)
                    continue
                self._expand(child, source_name, active, depth)
            children.append(child)
        node.children = children

    def _fragments(self, directive, scope, source_name, active, depth):
        location = f"{source_name}:{directive.meta.line}:{directive.meta.column}"
        pattern = str(directive.children[1])[1:-1]
        if not pattern or "\0" in pattern:
            raise IncludeError(f"{location}: error: invalid include path")
        # Retain the original pattern in filesystem diagnostics, including when
        # the failure comes from a wildcard match rather than the directive.
        try:
            for path in _matching_paths(pattern, self.include_paths):
                if depth >= self.max_depth:
                    raise ValueError(f"include nesting limit ({self.max_depth}) exceeded")
                identity = path.resolve(strict=True)
                if identity in active:
                    chain = " -> ".join(str(item) for item in (*active, identity))
                    raise ValueError(f"include cycle: {chain}")
                text = _read_regular_file(path)
                # EOF is a statement boundary even when the included file lacks
                # a final newline. Delimiters still belong to this parse only.
                if not text.endswith("\n"):
                    text += "\n"
                try:
                    child = self.parse_fragment(text, scope)
                except UnexpectedInput as exc:
                    line = exc.line if exc.line and exc.line > 0 else text.count("\n")
                    column = exc.column if exc.column and exc.column > 0 else 1
                    context = exc.get_context(text).rstrip()
                    raise IncludeError(
                        f"{identity}:{line}:{column}: error: invalid syntax in included file "
                        f"({scope}); each file must have balanced delimiters\n"
                        f"{str(exc).rstrip()}\n{context}"
                    ) from exc
                self._expand(child, str(identity), (*active, identity), depth + 1)
                yield child
        except IncludeError as exc:
            raise IncludeError(f"{exc}\n  included from {location}") from exc
        except (OSError, UnicodeError, RuntimeError, ValueError) as exc:
            raise IncludeError(f"{location}: error: cannot include {pattern!r}: {exc}") from exc
