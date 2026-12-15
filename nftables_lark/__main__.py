import argparse
from pathlib import Path
import sys
from lark.exceptions import UnexpectedInput
from . import IncludeError, emit, parse, parse_tree

def main():
    ap = argparse.ArgumentParser(description="Parse the implemented native nft command-file subset.")
    ap.add_argument("file", type=Path)
    ap.add_argument("-I", "--include", "--includepath", dest="include_paths", action="append",
                    default=[], metavar="DIR", help="search DIR for relative includes in place of the working directory")
    ap.add_argument("--tree", action="store_true", help="show the Lark concrete syntax tree")
    ap.add_argument("--emit", type=Path, help="write canonical native nft syntax")
    args = ap.parse_args()
    try:
        source = args.file.read_text(encoding="utf-8")
        options = dict(source_name=str(args.file), resolve_includes=True, include_paths=args.include_paths)
        if args.tree:
            print(parse_tree(source, **options).pretty())
        else:
            ast = parse(source, **options)
            if args.emit:
                args.emit.write_text(emit(ast), encoding="utf-8")
            else:
                print(ast)
    except (IncludeError, UnexpectedInput, OSError, UnicodeError) as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(2)

if __name__ == "__main__":
    main()
