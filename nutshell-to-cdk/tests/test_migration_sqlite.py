"""End-to-end SQLite migration tests against genuine Nutshell schema-47 databases."""

from __future__ import annotations

import asyncio
import json
import pathlib
import sqlite3
from typing import Dict, Tuple

from click.testing import CliRunner
from nutshell_to_cdk.cli import cli
from nutshell_to_cdk.crypto import derive_root_pubkey_hex, seed_bytes_from_inputs
from nutshell_to_cdk.migrator import migrate_database
from nutshell_to_cdk.models import MigrationOptions
from nutshell_to_cdk.preflight import run_preflight
from nutshell_to_cdk.verifier import verify_migration

from .conftest import (
    MELT_FAILED_ID,
    MELT_PAID_ID,
    MQ_ISSUED_ID,
    TEST_MNEMONIC,
    TEST_RAW_SEED,
    populate_standard_nutshell_db,
)


def test_full_sqlite_migration_and_verification(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    target_path = tmp_path / "cdk-mintd.sqlite"

    preflight = asyncio.run(run_preflight(str(src_path)))
    assert preflight.ok
    assert preflight.schema_version == 47
    assert preflight.supported_keysets == 2
    assert preflight.mint_quotes == 3
    assert preflight.melt_quotes == 4
    assert preflight.promises_signed == 3
    assert preflight.promises_pending == 1
    assert preflight.proofs_spent == 2
    assert preflight.proofs_pending == 1

    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(target_path),
                mnemonic=TEST_MNEMONIC,
                verify_after=True,
            )
        )
    )
    assert report.keysets_migrated == 2
    assert report.mint_quotes_migrated == 3
    assert report.mint_quote_payments_inserted == 2  # ISSUED + PAID
    assert report.mint_quote_issued_inserted == 1  # ISSUED only
    assert report.melt_quotes_migrated == 4
    assert report.promises_signed_migrated == 3
    assert report.promises_pending_migrated == 1
    assert report.proofs_spent_migrated == 2
    assert report.proofs_pending_migrated == 1
    assert report.mint_info_seeded is True
    assert report.seed_verified is True
    assert report.verification is not None and report.verification.passed

    # Inspect CDK SQLite rows directly to verify exact CDK v0.18.0 binary/JSON formats
    conn = sqlite3.connect(str(target_path))
    try:
        # Keyset versions normalized & amounts preserved as 64-element JSON
        ks_rows = conn.execute(
            "SELECT id, unit, derivation_path_index, amounts, issuer_version FROM keyset"
        ).fetchall()
        assert len(ks_rows) == 2
        for _id, _unit, dp_idx, amounts_json, issuer_ver in ks_rows:
            assert dp_idx == 0
            assert len(json.loads(amounts_json)) == 64
            assert issuer_ver == "nutshell/1.0.0"

        # Mint quote accounting must NOT be doubled (PR #2016 bug check)
        mq_issued = conn.execute(
            "SELECT amount, amount_paid, amount_issued, payment_method, request_lookup_id_kind "
            "FROM mint_quote WHERE id = ?",
            (MQ_ISSUED_ID,),
        ).fetchone()
        assert mq_issued == (12, 12, 12, "bolt11", "payment_hash")

        # Melt quote Bolt11 JSON vs Custom JSON + FAILED -> UNPAID
        melt_paid = conn.execute(
            "SELECT request, state, payment_proof FROM melt_quote WHERE id = ?",
            (MELT_PAID_ID,),
        ).fetchone()
        assert "Bolt11" in json.loads(melt_paid[0])
        assert melt_paid[1] == "PAID"
        assert melt_paid[2] == "preimage-hex-01"

        melt_failed = conn.execute(
            "SELECT request, state FROM melt_quote WHERE id = ?",
            (MELT_FAILED_ID,),
        ).fetchone()
        assert "Custom" in json.loads(melt_failed[0])
        assert melt_failed[1] == "UNPAID"

        # Blind signatures stored as 33-byte BLOBs with order_index preserved
        bs_rows = conn.execute(
            "SELECT blinded_message, c, order_index FROM blind_signature ORDER BY order_index"
        ).fetchall()
        assert len(bs_rows) == 4
        signed_rows = [r for r in bs_rows if r[1] is not None]
        pending_rows = [r for r in bs_rows if r[1] is None]
        assert len(signed_rows) == 3
        assert len(pending_rows) == 1
        assert [r[2] for r in signed_rows] == [0, 1, 2]
        assert all(isinstance(r[0], bytes) and len(r[0]) == 33 for r in bs_rows)
        assert all(isinstance(r[1], bytes) and len(r[1]) == 33 for r in signed_rows)

        # Proofs stored as 33-byte BLOBs with exact SPENT/PENDING states
        proof_rows = conn.execute("SELECT y, c, state, witness FROM proof").fetchall()
        assert len(proof_rows) == 3
        assert all(isinstance(r[0], bytes) and len(r[0]) == 33 for r in proof_rows)
        assert all(isinstance(r[1], bytes) and len(r[1]) == 33 for r in proof_rows)
        assert {r[2] for r in proof_rows} == {"SPENT", "PENDING"}

        # kv_store mint_info.pubkey matches BIP32 root pubkey
        kv_val = conn.execute(
            "SELECT value FROM kv_store WHERE primary_namespace='cdk_mint' "
            "AND secondary_namespace='config' AND key='mint_info'"
        ).fetchone()
        assert kv_val is not None
        mint_info = json.loads(kv_val[0].decode("utf-8"))
        expected_root = derive_root_pubkey_hex(
            seed_bytes_from_inputs(mnemonic=TEST_MNEMONIC)
        )
        assert mint_info == {"pubkey": expected_root, "nuts": {}}

        # keyset_amounts & keyset_epoch
        epoch = conn.execute("SELECT epoch FROM keyset_epoch WHERE id = 0").fetchone()[
            0
        ]
        assert epoch == 2
        amounts_map = {
            r[0]: (r[1], r[2])
            for r in conn.execute(
                "SELECT keyset_id, total_issued, total_redeemed FROM keyset_amounts"
            )
        }
        assert amounts_map[meta["sat_ks_id"]] == (12, 4)
        assert amounts_map[meta["usd_ks_id"]] == (2, 2)
    finally:
        conn.close()

    # Independent verification command passes
    ver = asyncio.run(verify_migration(source=str(src_path), target=str(target_path)))
    assert ver.passed


def test_legacy_raw_seed_migration(tmp_path: pathlib.Path) -> None:
    src_path = tmp_path / "legacy_seed.sqlite3"
    target_path = tmp_path / "cdk_legacy.sqlite"
    populate_standard_nutshell_db(
        src_path, mnemonic=None, raw_seed=TEST_RAW_SEED, version="0.22.1"
    )

    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(target_path),
                seed=TEST_RAW_SEED,
            )
        )
    )
    assert report.seed_verified is True
    assert report.mint_info_seeded is True
    assert report.mint_pubkey == derive_root_pubkey_hex(TEST_RAW_SEED.encode("utf-8"))


def test_cli_preflight_migrate_verify(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, _ = standard_nutshell_db
    target_path = tmp_path / "cli_target.sqlite"
    runner = CliRunner()

    res_pre = runner.invoke(
        cli, ["preflight", "--source", str(src_path), "--json-output"]
    )
    assert res_pre.exit_code == 0
    assert json.loads(res_pre.output)["schema_version"] == 47

    res_mig = runner.invoke(
        cli,
        [
            "migrate",
            "--source",
            str(src_path),
            "--target",
            str(target_path),
            "--json-output",
        ],
        env={"MINT_MNEMONIC": TEST_MNEMONIC},
    )
    assert res_mig.exit_code == 0, res_mig.output
    data = json.loads(res_mig.output)
    assert data["keysets_migrated"] == 2
    assert data["mint_info_seeded"] is True

    res_ver = runner.invoke(
        cli, ["verify", "--source", str(src_path), "--target", str(target_path)]
    )
    assert res_ver.exit_code == 0
    assert "Verification PASSED" in res_ver.output
