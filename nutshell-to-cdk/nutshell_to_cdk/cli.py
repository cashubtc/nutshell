"""Click CLI for Nutshell 1.0.0 -> CDK v0.18.0 database migration."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import pathlib
import sys
from typing import Optional

import click

from .migrator import migrate_database
from .models import CDK_TARGET_VERSION, DEFAULT_BATCH_SIZE, DbEngine, MigrationOptions
from .preflight import run_preflight
from .verifier import verify_live_mint_keys, verify_migration


def _read_secret_arg(
    direct: Optional[str], file_path: Optional[str], env_name: str
) -> Optional[str]:
    if direct:
        return direct
    if file_path:
        return pathlib.Path(file_path).read_text(encoding="utf-8").strip()
    env_val = os.environ.get(env_name)
    if env_val and env_val.strip():
        return env_val.strip()
    return None


@click.group()
def cli() -> None:
    """Migrate a Nutshell mint database (schema 38-47) to CDK v0.18.0."""


@cli.command("preflight")
@click.option("--source", required=True, help="Nutshell SQLite path or PostgreSQL URL.")
@click.option(
    "--source-engine",
    type=click.Choice(["sqlite", "postgres"]),
    default=None,
    help="Override source DB engine auto-detection.",
)
@click.option("--json-output", is_flag=True, help="Print machine-readable JSON report.")
def preflight_cmd(
    source: str, source_engine: Optional[DbEngine], json_output: bool
) -> None:
    """Inspect a stopped Nutshell database read-only before migrating."""
    report = asyncio.run(run_preflight(source, source_engine=source_engine))
    if json_output:
        click.echo(json.dumps(dataclasses.asdict(report), indent=2))
        sys.exit(0 if report.ok else 1)

    click.echo(f"Source engine:        {report.engine}")
    click.echo(f"Nutshell schema:      {report.schema_version}")
    click.echo(
        f"Keysets:              {report.supported_keysets}/{report.total_keysets} supported "
        f"(versions: {', '.join(report.keyset_versions) or 'none'})"
    )
    click.echo(f"Mint quotes:          {report.mint_quotes}")
    click.echo(f"Melt quotes:          {report.melt_quotes}")
    click.echo(
        f"Promises:             {report.promises_signed} signed, {report.promises_pending} pending"
    )
    click.echo(
        f"Proofs:               {report.proofs_spent} spent, {report.proofs_pending} pending"
    )

    if report.warnings:
        click.echo("\nWarnings:")
        for w in report.warnings:
            click.echo(f"  - {w}")

    if report.blockers:
        click.echo("\nBlockers:")
        for b in report.blockers:
            click.echo(f"  ! {b}")
        sys.exit(1)

    click.echo("\nPreflight passed with no blockers.")


@cli.command("migrate")
@click.option(
    "--source", required=True, help="Stopped Nutshell SQLite path or PostgreSQL URL."
)
@click.option(
    "--target",
    required=True,
    help="Fresh CDK v0.18.0 SQLite path or empty PostgreSQL URL.",
)
@click.option(
    "--source-engine",
    type=click.Choice(["sqlite", "postgres"]),
    default=None,
    help="Override source DB engine auto-detection.",
)
@click.option(
    "--target-engine",
    type=click.Choice(["sqlite", "postgres"]),
    default=None,
    help="Override target DB engine auto-detection.",
)
@click.option(
    "--mnemonic",
    default=None,
    help="Mint BIP-39 mnemonic (or set MINT_MNEMONIC env var / --mnemonic-file).",
)
@click.option(
    "--mnemonic-file",
    default=None,
    help="Path to file containing the mint BIP-39 mnemonic.",
)
@click.option(
    "--seed",
    default=None,
    help="Legacy raw MINT_PRIVATE_KEY seed (or set MINT_PRIVATE_KEY env var / --seed-file).",
)
@click.option(
    "--seed-file",
    default=None,
    help="Path to file containing the legacy MINT_PRIVATE_KEY seed.",
)
@click.option(
    "--mint-pubkey",
    default=None,
    help="Explicit compressed hex BIP32 root pubkey to seed kv_store without passing seed/mnemonic.",
)
@click.option(
    "--allow-empty-c",
    is_flag=True,
    help="Substitute secp256k1 generator G for spent melt-input proofs with empty C (nutshell#1199).",
)
@click.option(
    "--allow-orphans",
    is_flag=True,
    help="Skip promises/proofs referencing keysets missing from the keysets table.",
)
@click.option(
    "--allow-unknown-schema",
    is_flag=True,
    help="Proceed even if Nutshell schema version is outside 38..47.",
)
@click.option(
    "--deduplicate-quotes",
    is_flag=True,
    help="Remap duplicate mint/melt quote checking_id or request values so CDK unique indexes pass.",
)
@click.option(
    "--no-verify-seed",
    is_flag=True,
    help="Skip verifying that the provided mnemonic/seed derives at least one Nutshell keyset ID.",
)
@click.option(
    "--no-verify-after",
    is_flag=True,
    help="Skip running the independent post-migration DB verification.",
)
@click.option(
    "--batch-size",
    type=int,
    default=DEFAULT_BATCH_SIZE,
    show_default=True,
    help="Rows per streaming batch.",
)
@click.option("--json-output", is_flag=True, help="Print machine-readable JSON report.")
def migrate_cmd(
    source: str,
    target: str,
    source_engine: Optional[DbEngine],
    target_engine: Optional[DbEngine],
    mnemonic: Optional[str],
    mnemonic_file: Optional[str],
    seed: Optional[str],
    seed_file: Optional[str],
    mint_pubkey: Optional[str],
    allow_empty_c: bool,
    allow_orphans: bool,
    allow_unknown_schema: bool,
    deduplicate_quotes: bool,
    no_verify_seed: bool,
    no_verify_after: bool,
    batch_size: int,
    json_output: bool,
) -> None:
    """Migrate a stopped Nutshell database to a fresh CDK v0.18.0 database."""
    resolved_mnemonic = _read_secret_arg(mnemonic, mnemonic_file, "MINT_MNEMONIC")
    resolved_seed = (
        None
        if resolved_mnemonic
        else _read_secret_arg(seed, seed_file, "MINT_PRIVATE_KEY")
    )

    options = MigrationOptions(
        source=source,
        target=target,
        source_engine=source_engine,
        target_engine=target_engine,
        mnemonic=resolved_mnemonic,
        seed=resolved_seed,
        mint_pubkey=mint_pubkey,
        allow_empty_c=allow_empty_c,
        allow_orphans=allow_orphans,
        allow_unknown_schema=allow_unknown_schema,
        deduplicate_quotes=deduplicate_quotes,
        verify_seed=not no_verify_seed,
        verify_after=not no_verify_after,
        batch_size=batch_size,
    )

    try:
        report = asyncio.run(migrate_database(options))
    except Exception as exc:
        click.echo(f"Migration failed: {exc}", err=True)
        sys.exit(1)

    if json_output:
        click.echo(json.dumps(dataclasses.asdict(report), indent=2))
        return

    click.echo(
        f"Migrated Nutshell (schema {report.source_schema_version}, {report.source_engine}) "
        f"-> CDK v{CDK_TARGET_VERSION} ({report.target_engine})"
    )
    click.echo(
        f"  Keysets:          {report.keysets_migrated} migrated, "
        f"{len(report.keysets_skipped)} skipped"
    )
    click.echo(
        f"  Mint quotes:      {report.mint_quotes_migrated} "
        f"(payments={report.mint_quote_payments_inserted}, issued={report.mint_quote_issued_inserted})"
    )
    click.echo(f"  Melt quotes:      {report.melt_quotes_migrated}")
    click.echo(
        f"  Promises:         {report.promises_signed_migrated} signed, "
        f"{report.promises_pending_migrated} pending, {report.promises_skipped} skipped"
    )
    click.echo(
        f"  Proofs:           {report.proofs_spent_migrated} spent, "
        f"{report.proofs_pending_migrated} pending, {report.proofs_skipped} skipped, "
        f"{report.proofs_deduplicated} deduplicated"
    )
    if report.empty_c_placeholders_used:
        click.echo(
            f"  Empty-C fallback: {report.empty_c_placeholders_used} spent proof(s)"
        )
    if report.uncompressed_b_normalized:
        click.echo(f"  Normalized B_:    {report.uncompressed_b_normalized} promise(s)")
    click.echo(
        f"  kv_store seeded:  {'yes (' + str(report.mint_pubkey) + ')' if report.mint_info_seeded else 'no'}"
    )
    if report.verification is not None:
        click.echo(
            f"  Verification:     {'PASSED' if report.verification.passed else 'FAILED'} "
            f"({sum(report.verification.checks.values())}/{len(report.verification.checks)} checks)"
        )
    if report.warnings:
        click.echo("\nWarnings:")
        for w in report.warnings:
            click.echo(f"  - {w}")


@cli.command("verify")
@click.option("--source", required=True, help="Nutshell SQLite path or PostgreSQL URL.")
@click.option(
    "--target", required=True, help="Migrated CDK SQLite path or PostgreSQL URL."
)
@click.option(
    "--source-engine",
    type=click.Choice(["sqlite", "postgres"]),
    default=None,
)
@click.option(
    "--target-engine",
    type=click.Choice(["sqlite", "postgres"]),
    default=None,
)
@click.option("--allow-orphans", is_flag=True)
@click.option("--json-output", is_flag=True)
def verify_cmd(
    source: str,
    target: str,
    source_engine: Optional[DbEngine],
    target_engine: Optional[DbEngine],
    allow_orphans: bool,
    json_output: bool,
) -> None:
    """Independently verify a migrated CDK database against the Nutshell source."""
    report = asyncio.run(
        verify_migration(
            source=source,
            target=target,
            source_engine=source_engine,
            target_engine=target_engine,
            allow_orphans=allow_orphans,
        )
    )
    if json_output:
        click.echo(json.dumps(dataclasses.asdict(report), indent=2))
        sys.exit(0 if report.passed else 1)

    for name, ok in report.checks.items():
        click.echo(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if report.mismatches:
        click.echo("\nMismatches:")
        for m in report.mismatches:
            click.echo(f"  ! {m}")
        sys.exit(1)
    click.echo("\nVerification PASSED.")


@cli.command("verify-keys")
@click.argument("mint_url")
def verify_keys_cmd(mint_url: str) -> None:
    """Re-hash served `/v1/keys/{id}` from a running CDK mint against NUT-02 IDs."""
    ok, errors = verify_live_mint_keys(mint_url)
    if not ok:
        click.echo("Keyset ID verification FAILED:", err=True)
        for err in errors:
            click.echo(f"  ! {err}", err=True)
        sys.exit(1)
    click.echo(
        f"All served keysets at {mint_url} hash cleanly to their advertised NUT-02 IDs."
    )
