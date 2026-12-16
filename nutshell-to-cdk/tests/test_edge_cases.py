"""Edge-case tests covering real-world historical Nutshell database hazards."""

from __future__ import annotations

import asyncio
import json
import pathlib
import sqlite3
import time
from typing import Dict, Tuple

import pytest
from nutshell_to_cdk.crypto import SECP256K1_GENERATOR_BYTES, hash_to_curve
from nutshell_to_cdk.migrator import migrate_database
from nutshell_to_cdk.models import INT4_MAX, MigrationOptions
from nutshell_to_cdk.preflight import run_preflight

from .conftest import TEST_MNEMONIC, make_pubkey_hex


def test_empty_c_spent_proof_and_pending_proof_rejection(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    sat_ks_id = str(meta["sat_ks_id"])
    sec = "empty-c-spent-secret"
    y_hex = hash_to_curve(sec.encode("utf-8")).hex()

    conn = sqlite3.connect(str(src_path))
    conn.execute(
        "INSERT INTO proofs_used (amount, c, secret, y, id, created) VALUES (8, '', ?, ?, ?, ?)",
        (sec, y_hex, sat_ks_id, int(time.time())),
    )
    conn.commit()
    conn.close()

    # Refused without --allow-empty-c
    with pytest.raises(ValueError, match="empty C"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(tmp_path / "fail.sqlite"),
                    mnemonic=TEST_MNEMONIC,
                )
            )
        )

    # Succeeds with --allow-empty-c and writes secp256k1 generator G
    ok_target = tmp_path / "ok.sqlite"
    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(ok_target),
                mnemonic=TEST_MNEMONIC,
                allow_empty_c=True,
            )
        )
    )
    assert report.empty_c_placeholders_used == 1
    tconn = sqlite3.connect(str(ok_target))
    c_blob = tconn.execute(
        "SELECT c FROM proof WHERE y = ?", (bytes.fromhex(y_hex),)
    ).fetchone()[0]
    tconn.close()
    assert c_blob == SECP256K1_GENERATOR_BYTES

    # Pending proof with empty C MUST STILL FAIL even with --allow-empty-c
    p_sec = "empty-c-pending-secret"
    conn = sqlite3.connect(str(src_path))
    conn.execute(
        "INSERT INTO proofs_pending (amount, c, secret, y, id, created) VALUES (1, '', ?, ?, ?, ?)",
        (
            p_sec,
            hash_to_curve(p_sec.encode("utf-8")).hex(),
            sat_ks_id,
            int(time.time()),
        ),
    )
    conn.commit()
    conn.close()

    with pytest.raises(ValueError, match="Pending proof.*empty C"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(tmp_path / "fail_pending.sqlite"),
                    mnemonic=TEST_MNEMONIC,
                    allow_empty_c=True,
                )
            )
        )


def test_proof_in_both_tables_deduplicated_spent_wins(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    sat_ks_id = str(meta["sat_ks_id"])
    dup_secret = "secret-spent-1"  # already in proofs_used
    dup_y = hash_to_curve(dup_secret.encode("utf-8")).hex()

    conn = sqlite3.connect(str(src_path))
    conn.execute(
        "INSERT INTO proofs_pending (amount, c, secret, y, id, created) VALUES (4, ?, ?, ?, ?, ?)",
        (make_pubkey_hex(901), dup_secret, dup_y, sat_ks_id, int(time.time())),
    )
    conn.commit()
    conn.close()

    pre = asyncio.run(run_preflight(str(src_path)))
    assert pre.proofs_in_both_tables == 1

    target = tmp_path / "dedup.sqlite"
    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path), target=str(target), mnemonic=TEST_MNEMONIC
            )
        )
    )
    assert report.proofs_deduplicated == 1
    tconn = sqlite3.connect(str(target))
    state = tconn.execute(
        "SELECT state FROM proof WHERE y = ?", (bytes.fromhex(dup_y),)
    ).fetchone()[0]
    tconn.close()
    assert state == "SPENT"


def test_uncompressed_and_spaced_promise_b_normalized(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    sat_ks_id = str(meta["sat_ks_id"])
    uncompressed_b = make_pubkey_hex(777, compressed=False)
    compressed_b = make_pubkey_hex(777, compressed=True)

    conn = sqlite3.connect(str(src_path))
    conn.execute(
        "INSERT INTO promises (amount, id, b_, c_, created, order_index) VALUES (1, ?, ?, ?, ?, 9)",
        (
            sat_ks_id,
            f" {uncompressed_b.upper()}\n",
            make_pubkey_hex(778),
            int(time.time()),
        ),
    )
    conn.commit()
    conn.close()

    pre = asyncio.run(run_preflight(str(src_path)))
    assert pre.uncompressed_or_spaced_b == 1

    target = tmp_path / "uncompressed.sqlite"
    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path), target=str(target), mnemonic=TEST_MNEMONIC
            )
        )
    )
    assert report.uncompressed_b_normalized == 1
    tconn = sqlite3.connect(str(target))
    row = tconn.execute(
        "SELECT amount, order_index FROM blind_signature WHERE blinded_message = ?",
        (bytes.fromhex(compressed_b),),
    ).fetchone()
    tconn.close()
    assert row == (1, 9)


def test_orphan_and_legacy_pre015_keysets_handled_and_verified(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, _ = standard_nutshell_db
    now = int(time.time())
    conn = sqlite3.connect(str(src_path))
    # Pre-0.15 base64 keyset + dependent promise/proof
    conn.execute(
        "INSERT INTO keysets (id, derivation_path, valid_from, active, version, unit, amounts) "
        "VALUES ('legacyBase64', '0/0/0/0', ?, 0, '0.14.0', 'sat', '[]')",
        (now - 9999,),
    )
    conn.execute(
        "INSERT INTO promises (amount, id, b_, c_, created) VALUES (16, 'legacyBase64', ?, ?, ?)",
        (make_pubkey_hex(801), make_pubkey_hex(802), now - 9000),
    )
    # Orphan promise referencing missing keyset
    conn.execute(
        "INSERT INTO promises (amount, id, b_, c_, created) VALUES (1, '00deadbeef123456', ?, ?, ?)",
        (make_pubkey_hex(803), make_pubkey_hex(804), now - 500),
    )
    conn.commit()
    conn.close()

    # Refused without --allow-orphans
    with pytest.raises(ValueError, match="Orphan promise"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(tmp_path / "orphan_fail.sqlite"),
                    mnemonic=TEST_MNEMONIC,
                )
            )
        )

    # Succeeds and passes verification with --allow-orphans
    target = tmp_path / "orphan_ok.sqlite"
    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(target),
                mnemonic=TEST_MNEMONIC,
                allow_orphans=True,
            )
        )
    )
    assert report.keysets_skipped == ["legacyBase64"]
    assert report.promises_skipped == 2
    assert report.verification is not None and report.verification.passed


def test_historical_dirty_quotes_and_empty_amounts(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    sat_ks_id = str(meta["sat_ks_id"])
    now = int(time.time())

    conn = sqlite3.connect(str(src_path))
    # Clear amounts on sat keyset -> must repair to 64 amounts (NOT 32!)
    conn.execute("UPDATE keysets SET amounts = '[]' WHERE id = ?", (sat_ks_id,))
    # NULL state + literal 'None' checking_id on mint quote
    conn.execute(
        "INSERT INTO mint_quotes (quote, method, request, checking_id, unit, amount, created_time, state) "
        "VALUES ('mq-dirty-1', 'bolt11', 'req-dirty-1', 'None', 'sat', 5, ?, NULL)",
        (now - 50,),
    )
    # Y2038 overflow expiry + duplicate PAID melt checking_id
    conn.execute(
        "INSERT INTO melt_quotes (quote, method, request, checking_id, unit, amount, fee_reserve, created_time, state, expiry) "
        "VALUES ('melt-dup-1', 'bolt11', 'req-dup-1', ?, 'sat', 8, 1, ?, 'PAID', ?)",
        ("11" * 32, now - 40, INT4_MAX + 999_999),
    )
    conn.commit()
    conn.close()

    # Duplicate PAID melt checking_id fails by default
    with pytest.raises(ValueError, match="Multiple PAID/PENDING melt quotes"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(tmp_path / "dup_fail.sqlite"),
                    mnemonic=TEST_MNEMONIC,
                )
            )
        )

    target = tmp_path / "dirty_ok.sqlite"
    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(target),
                mnemonic=TEST_MNEMONIC,
                deduplicate_quotes=True,
            )
        )
    )
    assert report.verification is not None and report.verification.passed

    tconn = sqlite3.connect(str(target))
    amounts = json.loads(
        tconn.execute(
            "SELECT amounts FROM keyset WHERE id = ?", (sat_ks_id,)
        ).fetchone()[0]
    )
    assert len(amounts) == 64

    mq = tconn.execute(
        "SELECT request_lookup_id, request_lookup_id_kind, amount_paid FROM mint_quote WHERE id = 'mq-dirty-1'"
    ).fetchone()
    assert mq == ("mq-dirty-1", "custom", 0)

    melt_exp = tconn.execute(
        "SELECT expiry FROM melt_quote WHERE id = 'melt-dup-1'"
    ).fetchone()[0]
    assert melt_exp == INT4_MAX
    tconn.close()


def test_wrong_mnemonic_and_nonempty_target_guard(
    standard_nutshell_db: Tuple[pathlib.Path, Dict[str, object]],
    tmp_path: pathlib.Path,
) -> None:
    src_path, _ = standard_nutshell_db
    wrong_mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"

    with pytest.raises(ValueError, match="did not match ANY keyset"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(tmp_path / "wrong_seed.sqlite"),
                    mnemonic=wrong_mnemonic,
                )
            )
        )

    existing = tmp_path / "already_exists.sqlite"
    existing.write_bytes(b"not-empty")
    with pytest.raises(FileExistsError, match="already exists"):
        asyncio.run(
            migrate_database(
                MigrationOptions(
                    source=str(src_path),
                    target=str(existing),
                    mnemonic=TEST_MNEMONIC,
                )
            )
        )
