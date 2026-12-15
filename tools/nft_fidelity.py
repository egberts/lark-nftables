#!/usr/bin/env python3
"""Check emitted nft syntax with the real ``nft --check`` when available.

The parser prototype is deliberately permissive: it accepts a construct
syntactically and leaves semantic validation to nftables.  This harness closes
that loop for a curated set of fixtures:

1. parse each fixture with ``nftables_lark``,
2. format it with the canonical emitter,
3. write the generated file to a temporary directory,
4. run ``nft --check --file <generated>``.

If ``nft`` is not installed the run is reported as *skipped* (exit status 3)
rather than failed, so the parser test-suite remains usable in containers
without nftables.  Use ``--require`` to turn that into a failure.

Exit status: 0 = all checks passed, 1 = at least one check failed,
2 = nft missing with ``--require``, 3 = nft missing (skipped).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve()
REPO_ROOT = SCRIPT.parent.parent
DEFAULT_PROTOTYPE = REPO_ROOT / "nftables_lark_prototype"
DEFAULT_FIXTURES = DEFAULT_PROTOTYPE / "tests" / "nft_fixtures"
REEXEC_ENV = "NFT_FIDELITY_REEXEC"
VENV_PYTHONS = (
    REPO_ROOT / ".venv" / "bin" / "python",
    DEFAULT_PROTOTYPE / ".venv" / "bin" / "python",
)

PERMISSION_MARKERS = (
    "operation not permitted",
    "permission denied",
    "could not process rule",
    "you must be root",
)


def _venv_has_lark(python: Path) -> bool:
    if not python.is_file():
        return False
    venv = python.parent.parent
    patterns = (
        "lib/python*/site-packages/lark/__init__.py",
        "Lib/site-packages/lark/__init__.py",
    )
    return any(path for pattern in patterns for path in venv.glob(pattern))


def ensure_lark() -> None:
    """Re-exec with a project virtualenv when the current interpreter lacks lark."""
    try:
        import lark  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    if os.environ.get(REEXEC_ENV) == "1":
        raise RuntimeError(
            "cannot import lark; install it with 'python3 -m pip install "
            "\"lark>=1.1,<2\"' or run this script with the prototype virtualenv"
        )
    for python in VENV_PYTHONS:
        if _venv_has_lark(python):
            env = dict(os.environ)
            env[REEXEC_ENV] = "1"
            os.execve(str(python), [str(python), str(SCRIPT), *sys.argv[1:]], env)
    raise RuntimeError(
        "cannot import lark and no project virtualenv with lark was found"
    )


def load_prototype(prototype: Path):
    """Import ``nftables_lark`` from *prototype* without installing it."""
    sys.path.insert(0, str(prototype))
    from nftables_lark import emit, parse  # noqa: WPS433 (runtime import)
    return parse, emit


def discover_fixtures(locations: list[str]) -> list[Path]:
    paths: list[Path] = []
    for name in locations:
        path = Path(name)
        if path.is_dir():
            paths.extend(sorted(path.glob("*.nft")))
        elif path.is_file():
            paths.append(path)
        else:
            raise FileNotFoundError(f"fixture not found: {name}")
    return paths


def check_one(nft: str, parse, emit, fixture: Path, keep: Path | None) -> dict:
    result = {"fixture": str(fixture), "status": "error"}
    try:
        source = fixture.read_text(encoding="utf-8")
        generated = emit(parse(source, source_name=str(fixture)))
    except Exception as exc:  # parser bugs are reported, not hidden
        result.update(status="parse-failed", detail=f"{type(exc).__name__}: {exc}")
        return result

    if keep is not None:
        keep.mkdir(parents=True, exist_ok=True)
        target = keep / fixture.name
        target.write_text(generated, encoding="utf-8")
        cleanup = None
    else:
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".nft", prefix=f"{fixture.stem}-", delete=False,
            encoding="utf-8",
        )
        handle.write(generated)
        handle.close()
        target = Path(handle.name)
        cleanup = target

    try:
        completed = subprocess.run(
            [nft, "--check", "--file", str(target)],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        if cleanup is not None:
            cleanup.unlink(missing_ok=True)

    output = (completed.stdout + completed.stderr).strip()
    lowered = output.lower()
    if completed.returncode == 0:
        result.update(status="passed", generated=generated)
    elif any(marker in lowered for marker in PERMISSION_MARKERS):
        result.update(
            status="blocked",
            detail=(
                "nft --check needs CAP_NET_ADMIN (run as root or in a "
                f"controlled network namespace): {output}"
            ),
        )
    else:
        result.update(status="failed", detail=output)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "fixtures", nargs="*",
        help=f"fixture files or directories (default: {DEFAULT_FIXTURES})",
    )
    parser.add_argument("--prototype", type=Path, default=DEFAULT_PROTOTYPE)
    parser.add_argument("--nft", default=None, help="path to the nft executable")
    parser.add_argument(
        "--keep", type=Path, default=None,
        help="write generated files to this directory instead of a temp file",
    )
    parser.add_argument(
        "--require", action="store_true",
        help="fail instead of skipping when nft is unavailable",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args(argv)

    nft = shutil.which(args.nft) if args.nft else shutil.which("nft")
    if not nft:
        if args.nft:
            print(
                f"nft_fidelity: --nft is not an executable: {args.nft}",
                file=sys.stderr,
            )
            return 2
        message = (
            "nft executable not found; skipping fidelity checks "
            "(install nftables or pass --nft PATH)"
        )
        if args.json:
            print(json.dumps({"status": "skipped", "detail": message}, indent=2))
        else:
            print(message)
        return 2 if args.require else 3

    try:
        fixtures = discover_fixtures(args.fixtures or [str(DEFAULT_FIXTURES)])
    except FileNotFoundError as exc:
        print(f"nft_fidelity: {exc}", file=sys.stderr)
        return 2
    if not fixtures:
        print("nft_fidelity: no .nft fixtures found", file=sys.stderr)
        return 2

    try:
        ensure_lark()
    except RuntimeError as exc:
        print(f"nft_fidelity: {exc}", file=sys.stderr)
        return 2
    parse, emit = load_prototype(args.prototype)
    results = [check_one(nft, parse, emit, fixture, args.keep) for fixture in fixtures]

    if args.json:
        print(json.dumps({"nft": nft, "results": results}, indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(f"{result['status'].upper():14} {result['fixture']}")
            if result.get("detail"):
                for line in result["detail"].splitlines():
                    print(f"               {line}")

    failures = [result for result in results if result["status"] in ("failed", "parse-failed")]
    blocked = [result for result in results if result["status"] == "blocked"]
    if failures:
        return 1
    if blocked:
        print(
            "nft_fidelity: all parseable fixtures were checked, but nft refused "
            "to validate without CAP_NET_ADMIN; rerun as root for full fidelity.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
