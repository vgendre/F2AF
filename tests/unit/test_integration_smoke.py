"""
tests/test_integration_smoke.py
================================
End-to-end smoke test: hide → reveal → clear using the CLI.
Uses Click's CliRunner for isolation — no root, no mkfs.f2fs required.

Techniques chosen for the mock image capacity constraints:
  nat        — large capacity (null NAT entries × 4 B each)
  checkpoint — 4006 B fixed capacity, always fits
  nodesl     — tested separately via test_node_page_slack.py

Payload is 8 bytes so AES-GCM blob (52 B) fits in checkpoint capacity.
"""

import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from f2af.cli import cli


@pytest.fixture
def cli_image(tmp_path, mock_image_path) -> Path:
    img = tmp_path / "cli_test.img"
    shutil.copy(mock_image_path, img)
    return img


@pytest.fixture
def secret_file(tmp_path) -> Path:
    p = tmp_path / "secret.txt"
    p.write_bytes(b"f2af2025")  # 8 bytes → AES blob = 52 B, fits all techniques
    return p


@pytest.mark.parametrize("technique", ["nat", "checkpoint"])
def test_hide_reveal_clear_cycle(cli_image, secret_file, tmp_path, technique):
    """Full CLI pipeline: hide → reveal (match) → clear → reveal (empty)."""
    runner = CliRunner()
    recovered = tmp_path / "recovered.bin"
    pw = "integration_test_pw_2025"

    # --- hide ---
    r = runner.invoke(
        cli,
        [
            "hide",
            "--image",
            str(cli_image),
            "--technique",
            technique,
            "--input",
            str(secret_file),
            "--passphrase",
            pw,
            "--seed",
            "0",
        ],
    )
    assert r.exit_code == 0, f"hide failed:\n{r.output}"
    assert "OK Hidden" in r.output or "Hidden" in r.output

    # --- reveal ---
    r = runner.invoke(
        cli,
        [
            "reveal",
            "--image",
            str(cli_image),
            "--technique",
            technique,
            "--output",
            str(recovered),
            "--passphrase",
            pw,
            "--seed",
            "0",
        ],
    )
    assert r.exit_code == 0, f"reveal failed:\n{r.output}"
    assert recovered.read_bytes() == secret_file.read_bytes(), (
        "Recovered payload does not match original"
    )

    # --- clear ---
    r = runner.invoke(
        cli,
        [
            "clear",
            "--image",
            str(cli_image),
            "--technique",
            technique,
            "--seed",
            "0",
            "--yes",
        ],
    )
    assert r.exit_code == 0, f"clear failed:\n{r.output}"

    # --- post-clear reveal should find nothing ---
    r = runner.invoke(
        cli,
        [
            "reveal",
            "--image",
            str(cli_image),
            "--technique",
            technique,
            "--output",
            str(tmp_path / "post_clear.bin"),
            "--passphrase",
            pw,
            "--seed",
            "0",
        ],
    )
    assert r.exit_code == 0
    assert "No data found" in r.output or "No hidden data" in r.output


def test_wrong_passphrase_returns_error(cli_image, secret_file, tmp_path):
    """Wrong passphrase at reveal must fail with a non-zero exit code."""
    runner = CliRunner()
    runner.invoke(
        cli,
        [
            "hide",
            "--image",
            str(cli_image),
            "--technique",
            "nat",
            "--input",
            str(secret_file),
            "--passphrase",
            "correct_pw",
            "--seed",
            "0",
        ],
    )
    r = runner.invoke(
        cli,
        [
            "reveal",
            "--image",
            str(cli_image),
            "--technique",
            "nat",
            "--output",
            str(tmp_path / "bad.bin"),
            "--passphrase",
            "wrong_pw",
            "--seed",
            "0",
        ],
    )
    # Wrong passphrase raises InvalidTag inside decrypt and must exit cleanly with status 1
    assert r.exit_code == 1
    assert isinstance(r.exception, SystemExit)
    assert "Decryption failed" in r.output
