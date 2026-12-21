"""Compare the numbered grammar with the accepted corpus, without changing production."""
import argparse
import json
import sys
from pathlib import Path

from lark import UnexpectedInput

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from nftables_lark.modular import build_parser


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--size", type=int, default=20, help="cases per batch")
    cli.add_argument("--batch", type=int, help="run only this one-based batch")
    args = cli.parse_args()
    corpus = json.loads((ROOT / "tests/syntax_corpus.json").read_text(encoding="utf-8"))
    cases = sorted(corpus.items())
    if args.size < 1:
        cli.error("size must be positive")
    batches = [cases[i:i + args.size] for i in range(0, len(cases), args.size)]
    if args.batch is not None and not 1 <= args.batch <= len(batches):
        cli.error(f"batch must be between 1 and {len(batches)}")
    parser = build_parser()
    total = failed = 0
    for number, batch in enumerate(batches, 1):
        if args.batch is not None and number != args.batch:
            continue
        errors = 0
        for name, source in batch:
            try:
                parser.parse(source)
            except UnexpectedInput as exc:
                errors += 1
                print(f"  FAIL {name} at {exc.line}:{exc.column} {str(exc).splitlines()[0]}")
        print(f"Batch {number}/{len(batches)}: {len(batch)-errors}/{len(batch)} accepted")
        total += len(batch)
        failed += errors
    print(f"Modular syntax: {total-failed} accepted, {failed} rejected")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
