"""Differential fidelity checks against the real ``nft`` binary.

These tests are skipped when nft is unavailable.  When nft exists but the test
user lacks CAP_NET_ADMIN they are skipped as well, because ``nft --check``
cannot validate a ruleset without the netfilter netlink capability.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from nftables_lark import emit, parse

NFT = shutil.which("nft")
FIXTURES = Path(__file__).with_name("nft_fixtures")
FIXTURE_NAMES = sorted(path.name for path in FIXTURES.glob("*.nft"))

PERMISSION_MARKERS = (
    "operation not permitted",
    "permission denied",
    "could not process rule",
    "you must be root",
)

@pytest.mark.skipif(NFT is None, reason="nft executable is unavailable")
@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_nft_accepts_emitted_fixture(name, tmp_path):
    source = (FIXTURES / name).read_text(encoding="utf-8")
    generated = emit(parse(source, source_name=name))
    target = tmp_path / name
    target.write_text(generated, encoding="utf-8")

    completed = subprocess.run(
        [NFT, "--check", "--file", str(target)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = (completed.stdout + completed.stderr).strip()
    if completed.returncode != 0 and any(
        marker in output.lower() for marker in PERMISSION_MARKERS
    ):
        pytest.skip(f"nft --check needs CAP_NET_ADMIN: {output}")
    assert completed.returncode == 0, (
        f"nft rejected emitted {name}:\n{generated}\n--- nft ---\n{output}"
    )


def test_fidelity_fixtures_are_parseable_without_nft():
    # Keep this independent of nft availability: a broken fixture should fail
    # even in a container where the differential test is skipped.
    assert FIXTURE_NAMES
    for name in FIXTURE_NAMES:
        source = (FIXTURES / name).read_text(encoding="utf-8")
        assert emit(parse(source, source_name=name)).strip()
