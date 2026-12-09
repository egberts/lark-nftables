"""End-to-end tests for the standalone ``main.py`` CLI."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from nftables_lark import parse

REPO_ROOT = Path(__file__).resolve().parents[2]
MAIN = REPO_ROOT / "main.py"
SAMPLE = Path(__file__).with_name("sample.nft")


def run_cli(*arguments: str, stdin: str | None = None):
    return subprocess.run(
        [sys.executable, str(MAIN), *arguments],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_check_mode():
    completed = run_cli(str(SAMPLE), "--check")
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.startswith("OK ")


def test_tree_mode_retains_production_names():
    completed = run_cli(str(SAMPLE), "--tree")
    assert completed.returncode == 0, completed.stderr
    assert "table_cmd" in completed.stdout
    assert "chain_decl" in completed.stdout


def test_emit_mode_produces_reparseable_syntax():
    completed = run_cli(str(SAMPLE), "--emit", "-")
    assert completed.returncode == 0, completed.stderr
    assert parse(completed.stdout).tables


def test_stdin_mode():
    source = SAMPLE.read_text(encoding="utf-8")
    completed = run_cli("-", "--check", stdin=source)
    assert completed.returncode == 0, completed.stderr
    assert "OK <stdin>" in completed.stdout


def test_invalid_input_reports_location_and_fails():
    completed = run_cli("-", "--check", stdin="table inet t { chain c { %%% } }")
    assert completed.returncode == 1
    assert "<stdin>:1:" in completed.stderr
    assert "error:" in completed.stderr


def test_verbose_mode_reports_interpreter_and_lark():
    completed = run_cli(str(SAMPLE), "--check", "--verbose")
    assert completed.returncode == 0, completed.stderr
    assert "interpreter:" in completed.stderr
    assert "lark:" in completed.stderr


def test_json_mode_is_valid_json():
    import json

    completed = run_cli(str(SAMPLE), "--json")
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["tables"][0]["name"] == "filter"


def test_multiple_files_emit_to_directory(tmp_path):
    second = tmp_path / "extra.nft"
    second.write_text(
        "table inet extra { chain c { meta mark 1 accept } }\n",
        encoding="utf-8",
    )
    output = tmp_path / "generated"
    completed = run_cli(str(SAMPLE), str(second), "--emit", str(output))
    assert completed.returncode == 0, completed.stderr
    assert sorted(path.name for path in output.glob("*.nft")) == [
        "extra.nft", "sample.nft"
    ]
    for path in output.glob("*.nft"):
        assert parse(path.read_text(encoding="utf-8")).tables
