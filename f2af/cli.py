"""
f2af.cli
========
Command-line interface for the f2af framework.

Commands
--------
  acquire    Acquire a raw partition image from an Android device via ADB
  audit      Scan all 6 technique regions and report hiding capacity + anomalies
  bench      Run full evaluation benchmark on all techniques against one image
  clear      Securely zero-fill hidden data from the chosen technique region
  estimate   Estimate hiding capacity for a specific technique (no I/O)
  experiment Run the complete 4-experiment research pipeline (E1-E4)
  export     Parse F2FS metadata regions and export structured data to CSV/JSON
  hide       Encrypt and embed a file using the specified technique
  list       List available hiding techniques and their target regions
  parse      Quick-parse the F2FS superblock and print key layout info
  reveal     Retrieve and decrypt hidden data from an F2FS image
  reliability Repeat read-only tool checks to verify output stability
  verify    Verify local image SHA-256 and acquisition chain-of-custody
  eval       Run three-metric evaluation on all registered techniques (legacy)
  dataset    Generate synthetic F2FS images with ground-truth artifacts

Usage examples
--------------
  f2af list
  f2af parse   --image disk.img
  f2af verify  --image disk.img --expected-sha256 <sha256>
  f2af reliability --image disk.img --repetitions 3
  f2af audit   --image disk.img
  f2af estimate --image disk.img --technique nat
  echo "this is secret data" > secret.txt
  f2af hide    --image disk.img --technique nat --input secret.txt --passphrase "pw"
  f2af reveal  --image disk.img --technique nat --output out.txt   --passphrase "pw"
  f2af clear   --image disk.img --technique nat
  f2af export  --image disk.img --output-dir results/
  f2af bench   --image disk.img --output bench.json
  f2af eval    --image disk.img --output eval.json
  f2af dataset --output data/synthetic --count 5 --size-mb 64
  f2af recover --image disk.img --format csv --output-dir results/recovery
  f2af timeline --image disk.img --format body | mactime -b - -d
  f2af timeline --image disk.img --anomalies-only --format csv
  f2af experiment --dry-run
"""

import hashlib
import json
import sys
import time
from pathlib import Path

import click
from cryptography.exceptions import InvalidTag
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from . import __version__
from .case_export.ontology import export_case_bundle
from .crypto.engine import decrypt, encrypt
from .evaluation.metrics import print_evaluation_table, run_full_evaluation
from .parser.image import F2FSImage
from .techniques.selection import make_technique

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

console = Console(legacy_windows=False)

TECHNIQUE_CHOICES = [
    "nat",
    "checkpoint",
    "sit",
    "orphan",
    "nodesl",
    "segment",
]

COMMAND_EXAMPLES = [
    ("list", "Show available hiding techniques", "f2af list"),
    ("examples", "Show command examples", "f2af examples"),
    (
        "parse",
        "Inspect an F2FS image superblock",
        "f2af parse --image data/images/f2af_64mb_000.img",
    ),
    (
        "parse",
        "Emit machine-readable JSON",
        "f2af parse --image data/images/f2af_64mb_000.img --json-out",
    ),
    (
        "estimate",
        "Estimate capacity without writing",
        "f2af estimate --image data/images/f2af_64mb_000.img --technique nat",
    ),
    (
        "verify",
        "Report a local image SHA-256",
        "f2af verify --image data/images/f2af_64mb_000.img",
    ),
    (
        "verify",
        "Compare an image with an expected SHA-256",
        "f2af verify --image data/images/f2af_64mb_000.img --expected-sha256 <sha256>",
    ),
    (
        "verify",
        "Verify an acquired image against chain-of-custody JSON",
        "f2af verify --image evidence/ud.img --coc evidence/ud.coc.json",
    ),
    (
        "reliability",
        "Repeat read-only checks to verify deterministic repeatability",
        "f2af reliability --image data/images/f2af_64mb_000.img --repetitions 3",
    ),
    (
        "audit",
        "Scan capacities and detectors",
        "f2af audit --image data/images/f2af_64mb_000.img --output results/audit.json",
    ),
    (
        "export",
        "Export NAT/SIT/checkpoint metadata",
        "f2af export --image data/images/f2af_64mb_000.img --output-dir results/export --format both",
    ),
    (
        "bench",
        "Run the benchmark suite on one image",
        "f2af bench --image data/images/f2af_64mb_000.img --output results/bench_results.json",
    ),
    (
        "experiment",
        "Run E1-E4 in dry-run/mock mode",
        "f2af experiment --dry-run --no-real-images --output-dir results/reproduction_n10_example",
    ),
    (
        "hide",
        "Embed an encrypted payload",
        "f2af hide --image /tmp/f2af_test.img --technique nat --input /tmp/secret.txt --passphrase pass123",
    ),
    (
        "reveal",
        "Recover an encrypted payload",
        "f2af reveal --image /tmp/f2af_test.img --technique nat --output /tmp/recovered.txt --passphrase pass123",
    ),
    (
        "clear",
        "Restore bytes from a matching committed transaction",
        "f2af clear --image /tmp/f2af_test.img --technique nat --yes",
    ),
    (
        "eval",
        "Run legacy capacity/stability/TSK checks",
        "f2af eval --image data/images/f2af_64mb_000.img --output results/eval_results.json",
    ),
    (
        "dataset",
        "Generate synthetic labeled images",
        "f2af dataset --output data/synthetic --count 5 --size-mb 64",
    ),
    (
        "recover",
        "Recover inode metadata",
        "f2af recover --image data/images/f2af_64mb_000.img --output-dir results/recovery --format both",
    ),
    (
        "timeline",
        "Generate timeline exports",
        "f2af timeline --image data/images/f2af_64mb_000.img --output-dir results/timeline --format all",
    ),
    (
        "timeline",
        "Export only anomaly-focused CSV/JSON",
        "f2af timeline --image data/images/f2af_64mb_000.img --anomalies-only --format csv",
    ),
    ("acquire", "List connected ADB devices", "f2af acquire --list-devices"),
    (
        "acquire",
        "Acquire full userdata partition",
        "f2af acquire --device emulator-5554 --partition userdata --output evidence/ud.img",
    ),
    (
        "acquire",
        "Quick triage: first 16384 blocks",
        "f2af acquire --partition userdata --output triage.img --blocks 16384",
    ),
]


def _sha256_file(path: str | Path) -> str:
    """Return the SHA-256 hex digest of a file on disk."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of a bytes object."""
    return hashlib.sha256(data).hexdigest()


def _ensure_parent_dir(path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


def _safe_text(value: object) -> str:
    """Return terminal-safe ASCII text for cross-platform CLI output."""
    text = str(value)
    return text.encode("ascii", errors="ignore").decode("ascii")


def _technique_registry():
    # Derived from the shared plugin registry so external `f2af.techniques`
    # entry-point plugins are available to the CLI automatically.
    from .techniques.registry import get_registry

    return get_registry()


def _all_technique_classes():
    from .techniques.registry import all_techniques

    return all_techniques()


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-v", "--version", prog_name="f2af")
def cli():
    """f2af - Flash Filesystem Anti-Forensic and Forensic Examination Framework.

    Supports F2FS anti-forensic carrier testing, forensic examination, anomaly
    detection, and active-inode metadata recovery. Run "f2af examples" for
    copy-paste usage for every command.
    """
    pass


@cli.command("examples")
def examples():
    """Show copy-paste examples for every f2af command."""
    t = Table(title="f2af command examples", border_style="dim", show_lines=True)
    t.add_column("Command", style="bold cyan", no_wrap=True)
    t.add_column("Purpose", style="white")
    t.add_column("Example", style="green")
    for command, purpose, example in COMMAND_EXAMPLES:
        t.add_row(command, purpose, example)
    console.print(t)
    console.print("[green]OK[/green] Listed command examples.")



# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


@cli.command("verify")
@click.option("--image", required=True, type=click.Path(exists=True), help="Local image path")
@click.option("--expected-sha256", default=None, help="Expected SHA-256 hex digest")
@click.option("--coc", default=None, type=click.Path(exists=True), help="Chain-of-custody JSON")
@click.option("--output", default=None, type=click.Path(), help="Optional JSON report path")
def verify(image, expected_sha256, coc, output):
    """Verify local image integrity with SHA-256 and optional CoC JSON."""
    from .acquisition.integrity import verify_image_integrity

    result = verify_image_integrity(
        image,
        expected_sha256=expected_sha256,
        coc_path=coc,
    )

    status = "PASS" if result.integrity_ok else "FAIL"
    colour = "green" if result.integrity_ok else "red"
    t = Table(title="F2AF Image Integrity", border_style="dim", show_lines=True)
    t.add_column("Field", style="bold cyan", no_wrap=True)
    t.add_column("Value", style="white")
    t.add_row("Status", f"[{colour}]{status}[/{colour}]")
    t.add_row("Image", result.image_path)
    t.add_row("Size", f"{result.size_bytes:,} bytes")
    t.add_row("SHA-256", result.sha256)
    if result.expected_sha256:
        t.add_row("Expected", result.expected_sha256)
        t.add_row("Expected match", str(result.matches_expected))
    if result.coc_path:
        t.add_row("CoC", result.coc_path)
        t.add_row("CoC host SHA-256", result.coc_sha256_host or "N/A")
        t.add_row("CoC device SHA-256", result.coc_sha256_device or "N/A")
        t.add_row("CoC host match", str(result.matches_coc_host))
        t.add_row("CoC device match", str(result.matches_coc_device))
    t.add_row("Checked at", result.checked_at_utc)
    console.print(t)

    for note in result.notes:
        prefix = "[green]OK[/green]" if "matched" in note or "report only" in note else "[yellow]NOTE[/yellow]"
        if "did not match" in note or "Could not" in note or "not a valid" in note:
            prefix = "[red]WARN[/red]"
        console.print(f"  {prefix} {_safe_text(note)}")

    if output:
        out = _ensure_parent_dir(output)
        out.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        console.print(f"\n[green]OK[/green] Integrity report saved -> [italic]{out}[/italic]")

    if not result.integrity_ok:
        raise SystemExit(1)
    console.print("\n[green]OK[/green] Integrity verification complete.")



# ---------------------------------------------------------------------------
# reliability
# ---------------------------------------------------------------------------


@cli.command("reliability")
@click.option("--image", required=True, type=click.Path(exists=True), help="Local image path")
@click.option("--repetitions", default=3, show_default=True, type=int, help="Repeat count")
@click.option("--seed", default=0, show_default=True)
@click.option("--no-audit", is_flag=True, default=False, help="Skip detector repeatability checks")
@click.option("--output", default=None, type=click.Path(), help="Optional JSON report path")
def reliability(image, repetitions, seed, no_audit, output):
    """Repeat read-only checks to measure F2AF output reliability."""
    from .acquisition.reliability import run_reliability_check

    try:
        result = run_reliability_check(
            image,
            repetitions=repetitions,
            seed=seed,
            include_audit=not no_audit,
        )
    except ValueError as exc:
        console.print(f"[red]ERROR:[/red] {_safe_text(exc)}")
        raise SystemExit(2)

    status = "PASS" if result.reliable else "FAIL"
    colour = "green" if result.reliable else "red"
    t = Table(title="F2AF Reliability Check", border_style="dim", show_lines=True)
    t.add_column("Check", style="bold cyan", no_wrap=True)
    t.add_column("Stable", justify="center")
    t.add_column("Detail", style="white")
    t.add_row("Overall", f"[{colour}]{status}[/{colour}]", result.image_path)
    t.add_row("SHA-256", str(result.stable_hash), "Local image digest repeated")
    t.add_row("Parse", str(result.stable_parse), "F2FS layout fields repeated")
    t.add_row("Capacity", str(result.stable_capacity), "Technique capacity estimates repeated")
    if result.stable_audit is not None:
        t.add_row("Audit", str(result.stable_audit), "Detector summaries repeated")
    else:
        t.add_row("Audit", "SKIP", "Disabled with --no-audit")
    t.add_row("Repetitions", str(result.repetitions), result.checked_at_utc)
    console.print(t)

    for note in result.notes:
        prefix = "[green]OK[/green]" if "stable" in note else "[yellow]NOTE[/yellow]"
        if "changed" in note:
            prefix = "[red]WARN[/red]"
        console.print(f"  {prefix} {_safe_text(note)}")

    if output:
        out = _ensure_parent_dir(output)
        out.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        console.print(f"\n[green]OK[/green] Reliability report saved -> [italic]{out}[/italic]")

    if not result.reliable:
        raise SystemExit(1)
    console.print("\n[green]OK[/green] Reliability check complete.")


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------


@cli.command("list")
def list_techniques():
    """List all available hiding techniques and their target F2FS regions."""
    rows = [
        (
            "nat",
            "NAT Null-Slot Embedding",
            "NAT",
            "~114 KiB",
            "null-entry ino fields + 1 B/block slack",
            "D1/D2/D3",
        ),
        (
            "checkpoint",
            "Stale-Checkpoint Reserved-Space Embedding",
            "Checkpoint",
            "~4 KiB",
            "stale-pack reserved[4010] field",
            "D2 only (D1/D3 miss)",
        ),
        (
            "sit",
            "SIT Tail-Padding Embedding",
            "SIT",
            "~13 KiB",
            "26-byte padding per SIT block",
            "D1/D2/D3",
        ),
        (
            "orphan",
            "Orphan-Inode Slot Reuse",
            "Orphan",
            "~4 KiB*",
            "inode slots beyond active count in footer",
            "D1/D2/D3",
        ),
        (
            "nodesl",
            "Inode Pointer-Array Slack Embedding",
            "NodePage",
            "~3.6 KiB*",
            "NULL_ADDR i_addr[] slots in inode node page",
            "D1/D2/D3",
        ),
        (
            "segment",
            "Low-Validity Segment Reuse",
            "Segment",
            "scales with image",
            "blocks in pre-free segments (validity < 10%)",
            "D2 (D1/D3 unreliable)",
        ),
    ]

    t = Table(title="f2af -- available hiding techniques", border_style="dim", show_lines=False)
    t.add_column("Key", style="bold cyan", no_wrap=True)
    t.add_column("Technique", style="bold white", no_wrap=True)
    t.add_column("Region", style="green")
    t.add_column("Capacity", style="yellow", justify="right")
    t.add_column("Hiding slot", max_width=46)
    t.add_column("Detectable by", style="red")

    for row in rows:
        t.add_row(*row)

    console.print(t)
    console.print(
        "  [dim]* T4/T5 require prior filesystem activity (capacity=0 on fresh images).[/dim]"
    )
    console.print(
        "  [dim]  Use [bold]f2af estimate --image <img> --technique <key>[/bold] for exact bytes.[/dim]"
    )
    console.print("[green]OK[/green] Listed 6 techniques (T1–T6).")


# ---------------------------------------------------------------------------
# parse
# ---------------------------------------------------------------------------


@cli.command("parse")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--json-out", is_flag=True, default=False, help="Print raw JSON")
def parse_cmd(image, json_out):
    """Quick-parse the F2FS superblock and print key layout information."""
    with F2FSImage(image, writable=False) as img:
        sb = img.sb
        bps = 2**sb.log_blocks_per_seg

        try:
            vol = sb.volume_name.rstrip(b"\x00").decode("utf-16-le", errors="ignore")
            vol = _safe_text(vol).strip() or "(unnamed)"
        except Exception:
            vol = "(parse error)"

        info = {
            "magic": f"0x{sb.magic:08X}",
            "f2fs_version": f"{sb.major_ver}.{sb.minor_ver}",
            "image_sha256": img.sha256,
            "volume_name": vol,
            "block_count": sb.block_count,
            "image_size_mb": round(sb.block_count * 4096 / 1024 / 1024, 1),
            "block_size_bytes": 4096,
            "blocks_per_seg": bps,
            "segment_size_kb": bps * 4096 // 1024,
            "segments_total": sb.segment_count,
            "segments_ckpt": sb.segment_count_ckpt,
            "segments_sit": sb.segment_count_sit,
            "segments_nat": sb.segment_count_nat,
            "segments_ssa": sb.segment_count_ssa,
            "segments_main": sb.segment_count_main,
            "cp_blkaddr": sb.cp_blkaddr,
            "sit_blkaddr": sb.sit_blkaddr,
            "nat_blkaddr": sb.nat_blkaddr,
            "ssa_blkaddr": sb.ssa_blkaddr,
            "main_blkaddr": sb.main_blkaddr,
            "root_ino": sb.root_ino,
        }

    if json_out:
        console.print_json(json.dumps(info, indent=2, ensure_ascii=True))
        return

    t = Table(title=f"F2FS superblock -- {Path(image).name}", border_style="dim")
    t.add_column("Field", style="cyan", no_wrap=True)
    t.add_column("Value", style="white", justify="right")

    t.add_row("Magic", info["magic"])
    t.add_row("F2FS version", info["f2fs_version"])
    t.add_row("SHA-256 (image)", info["image_sha256"][:24] + "...")
    t.add_row("Volume name", info["volume_name"])
    t.add_row("Image size", f"{info['image_size_mb']} MB  ({info['block_count']} x 4096 B)")
    t.add_row("Segment size", f"{info['segment_size_kb']} KB  ({info['blocks_per_seg']} blocks)")
    t.add_row("Segments (total)", str(info["segments_total"]))
    t.add_row("  Checkpoint", str(info["segments_ckpt"]))
    t.add_row("  SIT", str(info["segments_sit"]))
    t.add_row("  NAT", str(info["segments_nat"]))
    t.add_row("  SSA", str(info["segments_ssa"]))
    t.add_row("  Main area", str(info["segments_main"]))
    t.add_row("blkaddr CP", str(info["cp_blkaddr"]))
    t.add_row("blkaddr SIT", str(info["sit_blkaddr"]))
    t.add_row("blkaddr NAT", str(info["nat_blkaddr"]))
    t.add_row("blkaddr SSA", str(info["ssa_blkaddr"]))
    t.add_row("blkaddr Main", str(info["main_blkaddr"]))
    t.add_row("Root inode", str(info["root_ino"]))

    console.print(t)
    console.print(f"[green]OK[/green] Parsed superblock for [italic]{Path(image).name}[/italic].")


# ---------------------------------------------------------------------------
# estimate
# ---------------------------------------------------------------------------


@cli.command("estimate")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--technique", required=True, type=click.Choice(TECHNIQUE_CHOICES))
@click.option("--seed", default=0, show_default=True)
def estimate(image, technique, seed):
    """Estimate hiding capacity for a specific technique (read-only, no writes)."""
    registry = _technique_registry()
    TClass = registry[technique]

    with F2FSImage(image, writable=False, seed=seed) as img:
        t0 = time.monotonic()
        tech = make_technique(img, TClass, seed=seed)
        cap = tech.capacity()
        ms = (time.monotonic() - t0) * 1000

    size_mb = Path(image).stat().st_size // 1024 // 1024
    console.print(
        f"\n  Technique : [bold cyan]{TClass.name}[/bold cyan]  "
        f"(region: [green]{tech.region}[/green])\n"
        f"  Image     : [italic]{Path(image).name}[/italic]  ({size_mb} MB)\n"
        f"  Capacity  : [bold yellow]{cap:,} bytes[/bold yellow]  ({cap / 1024:.1f} KiB)\n"
        f"  Elapsed   : {ms:.1f} ms\n"
    )
    if cap == 0:
        console.print(
            "  [yellow]Warning:[/yellow] Zero capacity.\n"
            "  T4 (orphan) and T5 (nodesl) need prior filesystem activity.\n"
            "  Use --technique nat or --technique sit on any image."
        )
    console.print(f"[green]OK[/green] Estimated capacity for [bold cyan]{technique}[/bold cyan].")


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------


@cli.command("audit")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output", default=None, help="Optional JSON output file")
@click.option("--seed", default=0, show_default=True)
def audit(image, output, seed):
    """Scan all 6 technique regions and report capacity + structural anomalies."""
    from .analysis.detector import (
        EntropyAnomalyDetector,
        F2FSStructuralConsistencyDetector,
        MarkovChainTransitionDetector,
        TSKIntegrationDetector,
    )

    img_path = Path(image)
    registry = _technique_registry()
    cap_results = {}
    d1 = d2 = d3 = []

    with F2FSImage(image, writable=False, seed=seed) as img:
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning capacity...", total=None)
            for key, TClass in registry.items():
                try:
                    cap_results[key] = {
                        "name": TClass.name,
                        "region": TClass.region,
                        "bytes": make_technique(img, TClass, seed=seed).capacity(),
                    }
                except Exception as e:
                    cap_results[key] = {
                        "name": TClass.name,
                        "region": TClass.region,
                        "bytes": 0,
                        "error": str(e),
                    }

            progress.update(task, description="Running detectors...")
            try:
                d1 = EntropyAnomalyDetector(img).scan_all()
            except Exception:
                d1 = []
            try:
                d2 = F2FSStructuralConsistencyDetector(img).scan_all()
            except Exception:
                d2 = []
            try:
                d3 = MarkovChainTransitionDetector(img).scan_all()
            except Exception:
                d3 = []
            progress.remove_task(task)

    try:
        d4 = TSKIntegrationDetector(img_path).scan_all()
    except Exception:
        d4 = []

    # Capacity table
    ct = Table(
        title=f"Audit: {img_path.name} -- capacity scan", border_style="dim", show_lines=True
    )
    ct.add_column("Key", style="bold cyan", no_wrap=True)
    ct.add_column("Technique", style="white", no_wrap=True)
    ct.add_column("Region", style="green")
    ct.add_column("Capacity", style="yellow", justify="right")

    for key, info in cap_results.items():
        cap = info["bytes"]
        if cap > 0:
            ct.add_row(
                key, info["name"], info["region"], f"[bold]{cap:,} B[/bold]  ({cap / 1024:.1f} KiB)"
            )
        elif "error" in info:
            ct.add_row(key, info["name"], info["region"], f"[red]ERROR: {info['error'][:40]}[/red]")
        else:
            ct.add_row(
                key, info["name"], info["region"], "[dim]0 B (requires prior activity)[/dim]"
            )

    console.print(ct)

    # Detection table
    dt = Table(title="Anomaly detection scan", border_style="dim", show_lines=False)
    dt.add_column("Backend", style="bold", no_wrap=True)
    dt.add_column("Region", style="cyan", no_wrap=True)
    dt.add_column("Anomalous", justify="center")
    dt.add_column("Confidence", justify="right")
    dt.add_column("Evidence", max_width=55)

    for dr in d1 + d2 + d3 + d4:
        flag = "[bold red]YES[/bold red]" if dr.is_anomalous else "[green]no[/green]"
        conf = f"{dr.confidence:.2f}" if isinstance(dr.confidence, float) else str(dr.confidence)
        ev = _safe_text(dr.evidence or "")[:70]
        dt.add_row(_safe_text(dr.backend)[:26], _safe_text(dr.target_region), flag, conf, ev)

    console.print(dt)

    if output:
        data = {
            "image": str(img_path.resolve()),
            "capacity": cap_results,
            "detections": [dr.to_dict() for dr in d1 + d2 + d3 + d4],
        }
        out = _ensure_parent_dir(output)
        out.write_text(json.dumps(data, indent=2, default=str))
        console.print(f"[green]OK[/green] Audit saved -> [italic]{output}[/italic]")
    else:
        console.print("[green]OK[/green] Audit complete.")


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------


@cli.command("export")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output-dir", default="results/export", show_default=True)
@click.option(
    "--format", "fmt", type=click.Choice(["json", "csv", "both"]), default="both", show_default=True
)
@click.option("--seed", default=0, show_default=True)
def export_cmd(image, output_dir, fmt, seed):
    """Parse F2FS metadata regions and export structured data to CSV / JSON."""
    import csv as csv_mod
    import struct

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    img_path = Path(image)

    with F2FSImage(image, writable=False, seed=seed) as img:
        sb = img.sb
        bps = 2**sb.log_blocks_per_seg

        # NAT entries
        nat_rows = []
        for blk in range(min(sb.segment_count_nat * bps, 64)):
            raw = img.read_block(img.nat_blkaddr + blk)
            for e in range(455):
                # NAT entry is 9 bytes __packed: version(1)+ino(4)+block_addr(4)
                # Offset e*9: version at +0, ino at +1, block_addr at +5
                ino, baddr = struct.unpack_from("<II", raw, e * 9 + 1)
                nat_rows.append(
                    {
                        "block": blk,
                        "entry": e,
                        "ino": ino,
                        "block_addr": baddr,
                        "status": "null" if baddr in (0, 0xFFFFFFFF) else "allocated",
                    }
                )

        # SIT entries
        sit_rows = []
        for blk in range(min((sb.segment_count_sit * bps) // 2, 64)):
            raw = img.read_block(img.sit_blkaddr + blk)
            for e in range(55):
                (vblocks,) = struct.unpack_from("<H", raw, e * 74)
                sit_rows.append(
                    {
                        "block": blk,
                        "entry": e,
                        "segment": blk * 55 + e,
                        "vblocks": vblocks & 0x3FF,
                        "validity_pct": round((vblocks & 0x3FF) / 512 * 100, 1),
                    }
                )

        # Checkpoint info
        cp_rows = []
        for pack in range(2):
            # Packs are one segment apart (kernel __start_cp_addr); pack 1 at
            # cp_blkaddr + blocks_per_seg, not segment_count_ckpt segments away.
            blkaddr = img.cp_blkaddr + pack * bps
            raw = img.read_block(blkaddr)
            (cp_ver,) = struct.unpack_from("<Q", raw, 0)
            reserved = raw[86 : 86 + 4010]
            cp_rows.append(
                {
                    "pack": pack,
                    "blkaddr": blkaddr,
                    "cp_ver": cp_ver,
                    "reserved_nonzero": sum(1 for b in reserved if b != 0),
                    "anomalous": any(b != 0 for b in reserved),
                }
            )

    stem = img_path.stem
    console.print(f"\nExporting [bold]{img_path.name}[/bold] -> [italic]{output_dir}[/italic]\n")

    for name, rows in [
        ("nat_entries", nat_rows),
        ("sit_entries", sit_rows),
        ("checkpoint", cp_rows),
    ]:
        if fmt in ("json", "both"):
            p = out / f"{stem}_{name}.json"
            p.write_text(json.dumps(rows, indent=2))
            console.print(f"  [green]->[/green] {p}  ({len(rows)} records)")
        if fmt in ("csv", "both") and rows:
            p = out / f"{stem}_{name}.csv"
            with open(p, "w", newline="") as f:
                w = csv_mod.DictWriter(f, fieldnames=rows[0].keys())
                w.writeheader()
                w.writerows(rows)
            console.print(f"  [green]->[/green] {p}  ({len(rows)} rows)")

    console.print("\n[green]OK[/green] Export complete.")


# ---------------------------------------------------------------------------
# bench
# ---------------------------------------------------------------------------


@cli.command("bench")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output", default="bench_results.json", show_default=True)
@click.option("--seed", default=0, show_default=True)
def bench(image, output, seed):
    """Run full evaluation benchmark on all techniques and report timing."""
    from .analysis.detector import (
        EntropyAnomalyDetector,
        F2FSStructuralConsistencyDetector,
        MarkovChainTransitionDetector,
        TSKIntegrationDetector,
    )

    img_path = Path(image)
    registry = _technique_registry()
    bench_rows = []

    console.print(f"\n  Benchmarking [bold]{img_path.name}[/bold] ...\n")

    with F2FSImage(image, writable=False, seed=seed) as img:
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]{task.description:<38}"),
            BarColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("techniques...", total=len(registry) + 4)

            for key, TClass in registry.items():
                progress.update(task, description=f"  {TClass.name}")
                t0 = time.monotonic()
                cap = make_technique(img, TClass, seed=seed).capacity()
                ms = (time.monotonic() - t0) * 1000
                bench_rows.append(
                    {
                        "technique": TClass.name,
                        "region": TClass.region,
                        "capacity_bytes": cap,
                        "capacity_kib": round(cap / 1024, 2),
                        "cap_ms": round(ms, 2),
                    }
                )
                progress.advance(task)

            det_times = {}
            for label, fn in [
                ("D1 Entropy", lambda: EntropyAnomalyDetector(img).scan_all()),
                ("D2 Structural", lambda: F2FSStructuralConsistencyDetector(img).scan_all()),
                ("D3 Markov", lambda: MarkovChainTransitionDetector(img).scan_all()),
            ]:
                progress.update(task, description=f"  {label}")
                t0 = time.monotonic()
                try:
                    results_det = fn()
                except Exception:
                    results_det = []
                det_times[label] = {
                    "ms": round((time.monotonic() - t0) * 1000, 2),
                    "anomalies": sum(1 for r in results_det if r.is_anomalous),
                    "results": [r.to_dict() for r in results_det],
                }
                progress.advance(task)

    t0 = time.monotonic()
    try:
        d4 = TSKIntegrationDetector(img_path).scan_all()
    except Exception:
        d4 = []
    det_times["D4 TSK"] = {
        "ms": round((time.monotonic() - t0) * 1000, 2),
        "anomalies": sum(1 for r in d4 if r.is_anomalous),
        "results": [r.to_dict() for r in d4],
    }

    # Technique table
    tt = Table(title="Benchmark -- technique capacity", border_style="dim", show_lines=True)
    tt.add_column("Technique", style="bold white")
    tt.add_column("Region", style="green")
    tt.add_column("Capacity", style="yellow", justify="right")
    tt.add_column("Time", style="dim", justify="right")

    for row in bench_rows:
        tt.add_row(
            row["technique"],
            row["region"],
            f"{row['capacity_bytes']:,} B ({row['capacity_kib']} KiB)",
            f"{row['cap_ms']:.1f} ms",
        )
    console.print(tt)

    # Detector table
    dt = Table(title="Benchmark -- detector timing", border_style="dim")
    dt.add_column("Detector", style="bold")
    dt.add_column("Time", justify="right")
    dt.add_column("Anomalies found", justify="center")

    for label, info in det_times.items():
        n = info["anomalies"]
        dt.add_row(
            label,
            f"{info['ms']:.1f} ms",
            f"[bold red]{n}[/bold red]" if n > 0 else "[green]0[/green]",
        )
    console.print(dt)

    out = _ensure_parent_dir(output)
    out.write_text(
        json.dumps(
            {
                "image": str(img_path.resolve()),
                "seed": seed,
                "techniques": bench_rows,
                "detectors": det_times,
            },
            indent=2,
            default=str,
        )
    )
    console.print(f"\n[green]OK[/green] Benchmark saved -> [italic]{output}[/italic]")


# ---------------------------------------------------------------------------
# experiment
# ---------------------------------------------------------------------------


@cli.command("experiment")
@click.option("--dry-run", is_flag=True, default=False, help="Fast N=1 run (CI / smoke test)")
@click.option(
    "--no-real-images",
    is_flag=True,
    default=False,
    help="Use mock images (no root or mkfs.f2fs required)",
)
@click.option(
    "--pendrive",
    default=None,
    metavar="MOUNTPOINT",
    help="USB pendrive mount point (e.g. /mnt/usb)",
)
@click.option("--output-dir", default="results/reproduction_n10", show_default=True)
@click.option("--n-images-per-size", type=int, default=None, help="Override E1 images per size/cell")
@click.option("--image-size-mb", type=click.IntRange(min=40), multiple=True, help="E1 image size; repeat to select sizes")
@click.option("--n-stability-reps", type=int, default=None, help="Override E2 repetitions per technique/event cell")
@click.option("--n-detection-images", type=int, default=None, help="Override E3 tampered images per technique/payload cell")
@click.option("--n-clean-images-for-fpr", type=int, default=None, help="Override E3 clean images used for FPR estimation")
@click.option(
    "--single-report/--no-single-report",
    default=False,
    help="Optionally generate one consolidated Excel report under <output-dir>/csv/",
)
def experiment(dry_run, no_real_images, pendrive, output_dir, n_images_per_size, image_size_mb, n_stability_reps, n_detection_images, n_clean_images_for_fpr, single_report):
    """Run the complete E1-E4 research pipeline.

    \b
    Experiments:
      E1  Carrier operations (10 seeds x 64 MiB x 6 techniques)
      E2  Event outcomes (fsck / mount / GC / truncation proxy)
      E3  Detector coverage (D1-D3; four payload classes)
      E4  Recorded payload/encryption ablation

    \b
    Examples:
      f2af experiment --dry-run             # N=1 smoke test, no hardware
      f2af experiment                       # n=10/64 MiB loopback run
      f2af experiment --output-dir results/reproduction_n10_<unique-run> --image-size-mb 64
      f2af experiment --pendrive /mnt/usb   # real NAND flash
    """
    if pendrive and no_real_images:
        console.print("[red]ERROR:[/red] --pendrive and --no-real-images are mutually exclusive.")
        sys.exit(1)

    try:
        from experiments.runner import run_all
    except ImportError:
        console.print(
            "[red]ERROR:[/red] experiments package not found.\n"
            "  Run this command from the f2af project root directory."
        )
        sys.exit(1)

    mode = (
        "DRY-RUN"
        if dry_run
        else "PENDRIVE"
        if pendrive
        else "MOCK"
        if no_real_images
        else "LOOPBACK"
    )
    console.print(f"\n  Starting pipeline  [bold cyan]{mode}[/bold cyan]\n")

    t0 = time.monotonic()
    run_all(
        dry_run=dry_run,
        use_real_images=not no_real_images,
        pendrive_mountpoint=pendrive,
        single_report=single_report,
        output_dir=output_dir,
        n_images_per_size=n_images_per_size,
        image_sizes_mb=list(image_size_mb) or None,
        n_stability_reps=n_stability_reps,
        n_detection_images=n_detection_images,
        n_clean_images_for_fpr=n_clean_images_for_fpr,
    )
    elapsed = time.monotonic() - t0

    csv_dir = Path(output_dir) / "csv"
    console.print(f"\n[green]OK[/green] Pipeline complete in [bold]{elapsed:.1f}s[/bold]")
    console.print(f"  Raw JSON : [italic]{output_dir}/[/italic]")
    console.print(f"  CSVs     : [italic]{csv_dir}/[/italic]")
    if single_report:
        console.print(f"  Report   : [italic]{csv_dir / 'f2af_consolidated_report.xlsx'}[/italic]")
    console.print("  Note     : supplementary evidence packages are distributed separately")


# ---------------------------------------------------------------------------
# hide
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--technique", required=True, type=click.Choice(TECHNIQUE_CHOICES))
@click.option("--input", required=True, type=click.Path(exists=True))
@click.option("--passphrase", required=True, prompt=True, hide_input=True, confirmation_prompt=True)
@click.option("--seed", default=0, show_default=True)
@click.option("--allow-structural-change", is_flag=True, help="Permit checkpoint/node structural mutation on this working copy")
def hide(image, technique, input, passphrase, seed, allow_structural_change):
    """Encrypt and embed a file into an F2FS image using the chosen technique."""
    registry = _technique_registry()
    TClass = registry[technique]
    plaintext = Path(input).read_bytes()
    ciphertext = encrypt(plaintext, passphrase)

    # Chain-of-custody: hash image before any write
    sha_image_pre = _sha256_file(image)
    sha_payload = _sha256_bytes(plaintext)

    with F2FSImage(image, writable=True, seed=seed, lab_copy=True,
                   allow_structural_change=allow_structural_change) as img:
        t = make_technique(img, TClass, seed=seed)
        cap = t.capacity()

        if cap == 0:
            console.print(
                f"[red]ERROR:[/red] {TClass.name} has 0 capacity on this image.\n"
                "  T4/T5 require prior filesystem activity.\n"
                "  Use --technique nat or --technique sit."
            )
            sys.exit(1)

        if len(ciphertext) + 4 > cap:
            console.print(
                f"[red]ERROR:[/red] Encrypted payload plus frame ({len(ciphertext) + 4:,} B) "
                f"> capacity ({cap:,} B).\n"
                "  Use a smaller file or run [bold]f2af estimate[/bold] first."
            )
            sys.exit(1)

        try:
            written = t.write(ciphertext)
        except (ValueError, PermissionError, FileExistsError) as exc:
            # Covers capacity-framing errors and zero-length rejection from
            # f2af.techniques.base.frame_payload. Always present a clean
            # one-line diagnostic instead of a traceback.
            console.print(f"[red]ERROR:[/red] {exc}")
            sys.exit(1)

    # Chain-of-custody: hash image after write (outside context manager so
    # all buffered writes have been flushed to disk)
    sha_image_post = _sha256_file(image)

    console.print(
        f"\n[green]OK[/green] Hidden [bold]{written:,} bytes[/bold] "
        f"via [bold cyan]{TClass.name}[/bold cyan] -> {image}\n"
        f"  Plaintext  : {len(plaintext):,} B\n"
        f"  Ciphertext : {len(ciphertext):,} B\n"
        f"  Capacity   : {cap:,} B\n"
    )
    console.print(
        "  [bold]Chain of custody:[/bold]\n"
        f"    Image SHA-256 (pre-write):  {sha_image_pre}\n"
        f"    Image SHA-256 (post-write): {sha_image_post}\n"
        f"    Payload SHA-256:            {sha_payload}\n"
    )


# ---------------------------------------------------------------------------
# reveal
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--technique", required=True, type=click.Choice(TECHNIQUE_CHOICES))
@click.option("--output", required=True, type=click.Path())
@click.option("--passphrase", required=True, prompt=True, hide_input=True)
@click.option("--seed", default=0, show_default=True)
def reveal(image, technique, output, passphrase, seed):
    """Retrieve and decrypt hidden data from an F2FS image."""
    registry = _technique_registry()
    TClass = registry[technique]

    # Chain-of-custody: hash image before read (reveal is read-only)
    sha_image = _sha256_file(image)

    with F2FSImage(image, writable=False, seed=seed) as img:
        ciphertext = make_technique(img, TClass, seed=seed).read()

    if not ciphertext:
        console.print(
            f"[yellow]No data found[/yellow] in {TClass.name} region.\n"
            "  Region appears structurally normal (all zeros or unmodified)."
        )
        sys.exit(0)

    try:
        plaintext = decrypt(ciphertext, passphrase)
    except (InvalidTag, ValueError, OSError) as exc:
        msg = str(exc) or type(exc).__name__
        console.print(f"[red]Decryption failed:[/red] {msg}")
        sys.exit(1)

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(plaintext)

    sha_payload = _sha256_bytes(plaintext)

    console.print(
        f"\n[green]OK[/green] Recovered [bold]{len(plaintext):,} bytes[/bold] "
        f"via [bold cyan]{TClass.name}[/bold cyan] -> {output}\n"
        f"  Ciphertext read : {len(ciphertext):,} B\n"
    )
    console.print(
        "  [bold]Chain of custody:[/bold]\n"
        f"    Image SHA-256 (pre-write):  {sha_image}\n"
        f"    Image SHA-256 (post-write): {sha_image}  (read-only, unchanged)\n"
        f"    Payload SHA-256:            {sha_payload}\n"
    )


# ---------------------------------------------------------------------------
# clear
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--technique", required=True, type=click.Choice(TECHNIQUE_CHOICES))
@click.option("--seed", default=0, show_default=True)
@click.option(
    "--yes", "-y", is_flag=True, default=False, help="Skip confirmation prompt (use in scripts)"
)
def clear(image, technique, seed, yes):
    """Restore a native transaction; legacy synthetic carriers are zero-filled."""
    if not yes:
        click.confirm("Restore the native transaction (or zero the legacy synthetic carrier)?", abort=True)
    registry = _technique_registry()
    TClass = registry[technique]

    with F2FSImage(image, writable=True, seed=seed, lab_copy=True) as img:
        make_technique(img, TClass, seed=seed).clear()
        console.print(
            f"\n[green]OK[/green] Cleared [bold cyan]{TClass.name}[/bold cyan] "
            f"region in {image}\n"
            f"  SHA-256 after clear: {img.sha256[:32]}...\n"
        )


# ---------------------------------------------------------------------------
# eval  (legacy)
# ---------------------------------------------------------------------------


@cli.command("eval")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output", default="eval_results.json", show_default=True)
@click.option("--seed", default=0, show_default=True)
def eval_cmd(image, output, seed):
    """Run three-metric evaluation on all six techniques (legacy command)."""
    img_path = Path(image)
    sha, results = "", []

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as p:
        for TClass in _all_technique_classes():
            task = p.add_task(f"Evaluating {TClass.name}...", total=None)
            with F2FSImage(image, writable=True, seed=seed) as img:
                r = run_full_evaluation(make_technique(img, TClass, seed=seed), img_path)
                sha = img.sha256
                results.append(r)
            p.remove_task(task)

    print_evaluation_table(results)

    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps([r.to_dict() for r in results], indent=2))
    console.print(f"\n[green]OK[/green] Results -> {output}")

    case_path = out.with_suffix(".jsonld")
    export_case_bundle(results, sha, image, case_path, tool_version=__version__)
    console.print(f"[green]OK[/green] CASE/UCO -> {case_path}")


# ---------------------------------------------------------------------------
# dataset
# ---------------------------------------------------------------------------


@cli.command()
@click.option("--output", default="data/synthetic", show_default=True)
@click.option("--seed", default=42, show_default=True)
@click.option("--count", default=5, show_default=True)
@click.option("--size-mb", default=64, show_default=True)
@click.option("--payload-len", default=64, show_default=True)
def dataset(output, seed, count, size_mb, payload_len):
    """Generate synthetic F2FS images with ground-truth anti-forensic artifacts."""
    from .dataset.generator import DatasetGenerator

    gen = DatasetGenerator(Path(output), seed=seed, size_mb=size_mb)
    console.print(f"Generating [bold]{count}[/bold] images -> [italic]{output}[/italic] ...")
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as p:
        task = p.add_task("Generating...", total=None)
        records = gen.generate(_all_technique_classes(), n_images=count, payload_len=payload_len)
        p.remove_task(task)
    console.print(
        f"[green]OK[/green] {len(records)} images -- labels: {output}/dataset_labels.json"
    )
    console.print("[dim]Phase 2 schema covers all six registered techniques (T1–T6).[/dim]")


# ---------------------------------------------------------------------------
# recover - metadata recovery: scan NAT, extract inode MAC timestamps + names
# ---------------------------------------------------------------------------


@cli.command("recover")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output-dir", default="results/recovery", show_default=True)
@click.option(
    "--format", "fmt", type=click.Choice(["json", "csv", "both"]), default="both", show_default=True
)
@click.option(
    "--max-nat-blocks",
    default=128,
    show_default=True,
    help="NAT blocks to scan (128 = ~58k NIDs, covers <3.5 GB images)",
)
@click.option(
    "--include-deleted",
    is_flag=True,
    default=True,
    show_default=True,
    help="Include NAT/SIT stale candidates; this does not establish deletion",
)
@click.option("--seed", default=0, show_default=True)
def recover(image, output_dir, fmt, max_nat_blocks, include_deleted, seed):
    """Recover inode metadata (MAC timestamps, filenames, sizes) from F2FS image.

    \b
    Scans the NAT to build a virtual address table, then parses every
    allocated inode block in the main area to extract:
      - Filename, file type, permissions, UID/GID, size
      - M (mtime) -- last data modification
      - A (atime) -- last access  [unreliable with relatime/noatime]
      - C (ctime) -- last inode change
      - B (crtime) -- optional extra attribute, not decoded here (None)
      - Allocation triage: exact selected SIT bit; invalid mapping is a stale candidate,
        not proof that the file was deleted

    \b
    Based on: Oh & Hwang (2025) "Advanced forensic recovery of deleted
    file data in F2FS", FSI:DI (DFRWS track).

    \b
    Examples:
      f2af recover --image disk.img
      f2af recover --image disk.img --max-nat-blocks 256 --format json
    """
    import csv as csv_mod

    from .analysis.metadata_recovery import recover_metadata

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(image).stem

    with F2FSImage(image, writable=False, seed=seed) as img:
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(f"Scanning {max_nat_blocks} NAT blocks...", total=None)
            records = recover_metadata(
                img, max_nat_blocks=max_nat_blocks, include_deleted=include_deleted
            )
            progress.remove_task(task)

    active = sum(1 for r in records if r.allocation_status == "allocated")
    stale = sum(1 for r in records if r.allocation_status == "stale_candidate")
    deleted = sum(1 for r in records if r.is_deleted is True)
    anomalies = sum(1 for r in records if r.anomaly)

    console.print(
        f"\n  Recovered [bold]{len(records)}[/bold] inode records\n"
        f"  Allocated:       [green]{active}[/green]\n"
        f"  Stale candidates: [yellow]{stale}[/yellow]  (NAT/SIT conflict; deletion unconfirmed)\n"
        f"  Confirmed deleted: [yellow]{deleted}[/yellow]\n"
        f"  Anomalies: [red]{anomalies}[/red]  (timestamp manipulation indicators)\n"
    )

    if not records:
        console.print(
            "  [dim]No inodes found. Real images require mkfs.f2fs "
            "(mock images have no allocated inodes).[/dim]"
        )
        return

    # Preview table
    tbl = Table(title="Recovered inodes (most recent first)", border_style="dim", show_lines=False)
    tbl.add_column("NID", style="cyan", no_wrap=True)
    tbl.add_column("Name", style="white", max_width=30)
    tbl.add_column("Type", style="green")
    tbl.add_column("Size", justify="right")
    tbl.add_column("Mtime", style="dim", max_width=26)
    tbl.add_column("Status")
    tbl.add_column("Anomaly", max_width=35)

    for r in records[:25]:
        status = (
            "[green]allocated[/green]" if r.allocation_status == "allocated"
            else "[yellow]stale candidate[/yellow]" if r.allocation_status == "stale_candidate"
            else "[dim]unverified[/dim]"
        )
        tbl.add_row(
            str(r.nid),
            r.name or f"[nid:{r.nid}]",
            r.file_type,
            f"{r.i_size:,} B",
            r.mtime[:26],
            status,
            r.anomaly[:35] if r.anomaly else "",
        )
    if len(records) > 25:
        tbl.add_row("...", f"({len(records) - 25} more)", "", "", "", "", "")
    console.print(tbl)

    # Exports
    if fmt in ("json", "both"):
        p = out / f"{stem}_inodes.json"
        import json as json_mod

        p.write_text(json_mod.dumps([r.to_dict() for r in records], indent=2, default=str))
        console.print(f"  [green]->[/green] {p}")

    if fmt in ("csv", "both"):
        p = out / f"{stem}_inodes.csv"
        fields = list(records[0].to_dict().keys()) if records else []
        with open(p, "w", newline="") as f:
            w = csv_mod.DictWriter(f, fieldnames=fields, extrasaction="ignore", restval="")
            w.writeheader()
            w.writerows(r.to_dict() for r in records)
        console.print(f"  [green]->[/green] {p}")

    console.print("\n[green]OK[/green] Metadata recovery complete.")


# ---------------------------------------------------------------------------
# timeline - MAC timeline generation + exploratory timestamp flags
# ---------------------------------------------------------------------------


@cli.command("timeline")
@click.option("--image", required=True, type=click.Path(exists=True))
@click.option("--output-dir", default="results/timeline", show_default=True)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "csv", "body", "all"]),
    default="all",
    show_default=True,
    help="body=TSK mactime body file, csv=event table, json=full report",
)
@click.option("--max-nat-blocks", default=128, show_default=True)
@click.option(
    "--no-deleted", is_flag=True, default=False, help="Exclude deleted inodes from timeline"
)
@click.option(
    "--anomalies-only",
    is_flag=True,
    default=False,
    help="Show only inodes with timestamp anomalies",
)
@click.option("--seed", default=0, show_default=True)
def timeline(image, output_dir, fmt, max_nat_blocks, no_deleted, anomalies_only, seed):
    """Generate a MAC timeline and flag exploratory timestamp patterns.

    \b
    Builds a chronological timeline of all Modification, Access, and Change
    events extracted from F2FS inode metadata. Also applies four timestamp
    uncalibrated heuristics that flag patterns for examiner review:

      1. mtime > ctime  -- timestamp-order flag; intent unconfirmed
      2. mtime == epoch-zero on non-empty file  -- epoch-zero flag
      3. All timestamps identical with zero nanoseconds  -- touch(1) / tool artefact
      4. atime < mtime  -- ordering affected by workload and mount policy

    \b
    Output formats:
      csv   -- one row per MAC event, sorted chronologically
      json  -- full structured report with anomalies
      body  -- TSK/mactime pipe-delimited body file (pipe to mactime -b)

    \b
    Interpretation:
      These flags are exploratory; they do not authenticate events or prove intent.
    """
    from .analysis.timeline import (
        build_timeline,
        export_anomalies_csv,
        export_bodyfile,
        export_csv,
        export_json,
    )

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(image).stem

    with F2FSImage(image, writable=False, seed=seed) as img:
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Building timeline...", total=None)
            report = build_timeline(
                img, max_nat_blocks=max_nat_blocks, include_deleted=not no_deleted
            )
            progress.remove_task(task)

    console.print(
        f"\n  Image       : [italic]{Path(image).name}[/italic]\n"
        f"  SHA-256     : {report.image_sha256[:32]}...\n"
        f"  Inodes      : [bold]{report.total_inodes}[/bold]  "
        f"(allocated: [green]{report.active_inodes}[/green]  "
        f"confirmed deleted: [yellow]{report.deleted_inodes}[/yellow]  "
        f"unverified: [dim]{report.unverified_inodes}[/dim])\n"
        f"  MAC events  : [bold]{len(report.events)}[/bold]\n"
        f"  Anomalies   : [bold red]{report.anomaly_count}[/bold red]\n"
        f"  Earliest    : {report.earliest_event or 'none'}\n"
        f"  Latest      : {report.latest_event or 'none'}\n"
    )

    if not report.events:
        console.print("  [dim]No timeline events. Real images require mkfs.f2fs.[/dim]")
        return

    # Show anomalies prominently
    if report.anomalies:
        atbl = Table(
            title=f"Timestamp anomalies ({report.anomaly_count})",
            border_style="dim",
            show_lines=True,
        )
        atbl.add_column("NID", style="cyan", no_wrap=True)
        atbl.add_column("Name", style="white", max_width=28)
        atbl.add_column("Anomaly type", style="red")
        atbl.add_column("Description", max_width=50)
        atbl.add_column("Deleted", justify="center")

        for a in report.anomalies[:20]:
            atbl.add_row(
                str(a.nid),
                a.name,
                a.anomaly_type,
                a.description[:60] + "..." if len(a.description) > 60 else a.description,
                "yes" if a.is_deleted is True else "no" if a.is_deleted is False else "?",
            )
        console.print(atbl)

    # Show recent events unless anomalies-only
    if not anomalies_only:
        etbl = Table(
            title="Recent timeline events (latest 20)", border_style="dim", show_lines=False
        )
        etbl.add_column("Timestamp", style="dim", max_width=26)
        etbl.add_column("T", style="bold cyan", no_wrap=True)
        etbl.add_column("NID", style="cyan")
        etbl.add_column("Name", style="white", max_width=30)
        etbl.add_column("Type", style="green")
        etbl.add_column("Size", justify="right")
        etbl.add_column("Status")

        for ev in reversed(report.events[-20:]):
            status = (
                "[yellow]deleted[/yellow]" if ev.is_deleted is True
                else "" if ev.is_deleted is False
                else "[dim]unverified[/dim]"
            )
            etbl.add_row(
                ev.timestamp_iso[:26],
                ev.event_type,
                str(ev.nid),
                ev.name[:30],
                ev.file_type,
                f"{ev.i_size:,} B",
                status,
            )
        console.print(etbl)

    # Exports
    if fmt in ("csv", "all"):
        p = out / f"{stem}_timeline.csv"
        export_csv(report, p)
        console.print(f"  [green]->[/green] {p}  ({len(report.events)} events)")

    if fmt in ("json", "all"):
        p = out / f"{stem}_timeline.json"
        export_json(report, p)
        console.print(f"  [green]->[/green] {p}")

    if fmt in ("body", "all"):
        p = out / f"{stem}_bodyfile.txt"
        export_bodyfile(report, p)
        console.print(f"  [green]->[/green] {p}  (TSK mactime format)")

    if report.anomalies and fmt in ("csv", "all"):
        p = out / f"{stem}_anomalies.csv"
        export_anomalies_csv(report, p)
        console.print(f"  [green]->[/green] {p}  ({report.anomaly_count} anomaly records)")

    console.print("\n[green]OK[/green] Timeline complete.")


@cli.command("acquire")
@click.option("--device", "-d", default=None, help="ADB device serial (omit for single device)")
@click.option(
    "--partition",
    "-p",
    default="userdata",
    show_default=True,
    help="Partition name or full /dev/block path",
)
@click.option("--output", "-o", type=click.Path(), help="Output image path (required for acquisition)")
@click.option(
    "--blocks",
    "-n",
    default=None,
    type=int,
    help="Number of blocks to acquire (default: full partition)",
)
@click.option("--block-size", default=4096, show_default=True, help="dd block size (bytes)")
@click.option("--no-root", is_flag=True, default=False, help="Skip 'adb root' attempt")
@click.option(
    "--list-devices",
    "do_list",
    is_flag=True,
    default=False,
    help="List connected ADB devices and exit",
)
def acquire(device, partition, output, blocks, block_size, no_root, do_list):
    """Acquire a raw F2FS partition image from an Android device via ADB.

    Streams partition bytes to the host with SHA-256 chain-of-custody checks.
    Automated tests use simulated ADB; real Android/ADB device validation
    remains future work and a validation limitation.

    \b
    Examples:
      f2af acquire --list-devices
      f2af acquire --device emulator-5554 --partition userdata --output evidence/ud.img
      f2af acquire --partition userdata --output evidence/ud.img --blocks 16384
    """
    if not do_list and not output:
        raise click.UsageError("--output is required for acquisition.")

    try:
        from .acquisition.adb_acquire import ADBImageAcquirer
    except ImportError as e:
        console.print(f"[red]ERROR:[/red] Acquisition module not available: {e}")
        raise SystemExit(1)

    try:
        acq = ADBImageAcquirer(serial=device)
    except Exception as e:
        console.print(f"[red]ERROR:[/red] {_safe_text(e)}")
        raise SystemExit(1)

    if do_list:
        devices = acq.list_devices()
        t = Table(title="Connected ADB Devices", border_style="dim")
        t.add_column("Serial", style="cyan")
        t.add_column("State", style="green")
        t.add_column("Info", style="white")
        for d in devices:
            t.add_row(d["serial"], d["state"], d.get("info", ""))
        console.print(t)
        return

    out_path = Path(output)
    console.print(
        f"[cyan]f2af acquire[/cyan]  partition=[bold]{partition}[/bold]"
        f"  device=[bold]{device or 'auto'}[/bold]"
    )
    console.print(f"  Output  → {out_path}")
    if blocks:
        console.print(f"  Blocks  : {blocks} × {block_size} B = {blocks * block_size:,} B")
    else:
        console.print("  Blocks  : full partition")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Acquiring…", total=None)
        try:
            result = acq.acquire(
                partition=partition,
                output_path=out_path,
                block_size=block_size,
                blocks=blocks,
                require_root=not no_root,
            )
            progress.update(task, description="Done.")
        except Exception as e:
            progress.update(task, description="[red]FAILED[/red]")
            console.print(f"[red]ERROR:[/red] {_safe_text(e)}")
            raise SystemExit(1)

    status = "[green]PASS[/green]" if result.integrity_ok else "[red]FAIL[/red]"
    console.print(f"\n[bold]Integrity:[/bold] {status}")
    console.print(f"  SHA-256 device : {result.sha256_device or 'N/A'}")
    console.print(f"  SHA-256 host   : {result.sha256_host}")
    console.print(f"  Size           : {result.size_bytes:,} bytes")
    console.print(f"  Duration       : {result.start_utc} → {result.end_utc}")
    coc_path = out_path.with_suffix(".coc.json")
    console.print(f"  Chain-of-custody → {coc_path}")
    console.print(f"  Verify command    : f2af verify --image {out_path} --coc {coc_path}")
    if not result.integrity_ok:
        if result.sha256_device:
            console.print("[red]WARNING:[/red] SHA-256 mismatch. Evidence may be corrupted.")
        else:
            console.print("[red]WARNING:[/red] Device SHA-256 unavailable; integrity is unverified.")
        raise SystemExit(1)

    console.print(f"\n[green]OK[/green] Acquisition complete. Image → {out_path}")


def main():
    try:
        cli(standalone_mode=False)
        return 0
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except click.Abort:
        console.print("[yellow]Aborted.[/yellow]")
        return 1
    except ValueError as exc:
        console.print(f"[red]ERROR:[/red] {_safe_text(exc)}")
        return 1
    except Exception as exc:
        console.print(f"[red]ERROR:[/red] Unexpected failure: {_safe_text(exc)}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
