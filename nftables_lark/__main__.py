import argparse
from pathlib import Path
from lark.exceptions import UnexpectedInput
from . import parse, parse_tree, emit

def main():
    ap = argparse.ArgumentParser(description="Parse the implemented native nft command-file subset.")
    ap.add_argument("file", type=Path)
    ap.add_argument("--tree", action="store_true", help="show the Lark concrete syntax tree")
    ap.add_argument("--emit", type=Path, help="write canonical native nft syntax")
    args = ap.parse_args()
    source = args.file.read_text(encoding="utf-8")
    try:
        if args.tree:
            print(parse_tree(source).pretty())
        else:
            ast = parse(source, source_name=str(args.file))
            if args.emit:
                args.emit.write_text(emit(ast), encoding="utf-8")
            else:
                print(ast)
    except UnexpectedInput as exc:
        print(exc)
        raise SystemExit(2)

if __name__ == "__main__":
    main()
