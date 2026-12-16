"""Shared pytest fixtures building realistic Nutshell schema-47 SQLite databases."""

from __future__ import annotations

import asyncio
import json
import pathlib
import sqlite3
import time
from typing import List, Tuple, TypedDict

import pytest
from coincurve import PrivateKey
from nutshell_to_cdk.crypto import (
    derive_keyset_id_v1,
    derive_keyset_id_v2,
    derive_keyset_pubkeys,
    hash_to_curve,
    seed_bytes_from_inputs,
)

from cashu.core.db import Database
from cashu.core.migrations import migrate_databases
from cashu.mint import migrations as mint_migrations

TEST_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)
TEST_RAW_SEED = "legacy-nutshell-raw-seed-0123456789abcdef"


# Spec-valid, cryptographically signed BOLT11 invoice verified by Rust `lightning-invoice`.
SAMPLE_BOLT11 = (
    "lnbc100n1p4jr96udqqpp56xpq3afv8r5t0gj2537gr3cv2hsx34caxz0dmz3fw3ng6ae9f47s"
    "sp59g4z52329g4z52329g4z52329g4z52329g4z52329g4z52329g4q9qrsgqcqzyshnm53rvz"
    "5dkplh4htgjlq4qhyqxrlsfhnwu5j82ayhdavcgamvak6rxuzuavqmg0n23437yshmr92ty47d"
    "ls4drx4d8qxyl9fqqm33qq8z5cry"
)


MQ_ISSUED_ID = "00000000-0000-4000-8000-000000000001"
MQ_PAID_ID = "00000000-0000-4000-8000-000000000002"
MQ_UNPAID_ID = "00000000-0000-4000-8000-000000000003"
MELT_PAID_ID = "10000000-0000-4000-8000-000000000001"
MELT_PENDING_ID = "10000000-0000-4000-8000-000000000002"
MELT_UNPAID_ID = "10000000-0000-4000-8000-000000000003"
MELT_FAILED_ID = "10000000-0000-4000-8000-000000000004"


def make_pubkey_hex(seed_int: int, *, compressed: bool = True) -> str:
    priv = PrivateKey(seed_int.to_bytes(32, "big"))
    return priv.public_key.format(compressed=compressed).hex()


def create_empty_nutshell_db(db_path: pathlib.Path) -> None:
    """Initialize a genuine Nutshell database at current HEAD schema (47)."""
    db = Database("mint", str(db_path.parent))
    # Point Database directly at the requested filename by using its standard path
    # and copying if needed.
    asyncio.run(migrate_databases(db, mint_migrations))
    default_file = db_path.parent / "mint.sqlite3"
    if default_file != db_path:
        default_file.rename(db_path)


SignedPromiseFixture = Tuple[int, str, str, str, int]


class FixtureMeta(TypedDict):
    sat_ks_id: str
    usd_ks_id: str
    signed_promises: List[SignedPromiseFixture]
    pending_b: str
    spent_ys: List[str]
    pending_ys: List[str]


def populate_standard_nutshell_db(
    db_path: pathlib.Path,
    *,
    mnemonic: str | None = TEST_MNEMONIC,
    raw_seed: str | None = None,
    version: str = "1.0.0",
) -> FixtureMeta:
    """Populate a realistic Nutshell schema-47 SQLite DB with keysets, quotes, promises, proofs."""
    create_empty_nutshell_db(db_path)

    seed_bytes = seed_bytes_from_inputs(mnemonic=mnemonic, seed=raw_seed)
    amounts_64 = [1 << i for i in range(64)]

    sat_path = "m/0'/0'/0'"
    sat_pubkeys = derive_keyset_pubkeys(seed_bytes, sat_path, amounts_64)
    sat_ks_id = derive_keyset_id_v1(sat_pubkeys)

    now = int(time.time())
    usd_final_expiry = now + 86400 * 30

    usd_path = "m/0'/1'/0'"
    usd_pubkeys = derive_keyset_pubkeys(seed_bytes, usd_path, amounts_64)
    usd_ks_id = derive_keyset_id_v2(
        usd_pubkeys, unit="usd", input_fee_ppk=100, final_expiry=usd_final_expiry
    )

    conn = sqlite3.connect(str(db_path))
    try:
        # Keysets (sat v1 + usd v2)
        conn.execute(
            """
            INSERT INTO keysets (
                id, derivation_path, valid_from, valid_to, active, version,
                unit, input_fee_ppk, amounts, final_expiry
            )
            VALUES (?, ?, ?, NULL, 1, ?, 'sat', 0, ?, NULL)
            """,
            (sat_ks_id, sat_path, now - 3600, version, json.dumps(amounts_64)),
        )
        conn.execute(
            """
            INSERT INTO keysets (
                id, derivation_path, valid_from, valid_to, active, version,
                unit, input_fee_ppk, amounts, final_expiry
            )
            VALUES (?, ?, ?, NULL, 1, ?, 'usd', 100, ?, ?)
            """,
            (
                usd_ks_id,
                usd_path,
                now - 1800,
                f"nutshell/{version}",
                json.dumps(amounts_64),
                usd_final_expiry,
            ),
        )

        # Mint quotes: ISSUED, PAID, UNPAID
        mq_issued_hash = "aa" * 32
        mq_paid_hash = "bb" * 32
        mq_unpaid_hash = "cc" * 32
        conn.executemany(
            """
            INSERT INTO mint_quotes (
                quote, method, request, checking_id, unit, amount,
                created_time, paid_time, state, pubkey, issued_time,
                last_checked, amount_paid, amount_issued, updated_at
            )
            VALUES (?, 'bolt11', ?, ?, 'sat', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    MQ_ISSUED_ID,
                    "lnbcrt100n1issuedreq",
                    mq_issued_hash,
                    12,
                    now - 600,
                    now - 590,
                    "ISSUED",
                    make_pubkey_hex(101),
                    now - 580,
                    now - 580,
                    12,
                    12,
                    now - 580,
                ),
                (
                    MQ_PAID_ID,
                    "lnbcrt200n1paidreq",
                    mq_paid_hash,
                    32,
                    now - 300,
                    now - 290,
                    "PAID",
                    None,
                    None,
                    now - 250,
                    32,
                    0,
                    now - 290,
                ),
                (
                    MQ_UNPAID_ID,
                    "lnbcrt300n1unpaidreq",
                    mq_unpaid_hash,
                    64,
                    now - 100,
                    None,
                    "UNPAID",
                    None,
                    None,
                    None,
                    0,
                    0,
                    now - 100,
                ),
            ],
        )

        # Melt quotes: PAID (valid bolt11), PENDING, UNPAID, FAILED (maps to UNPAID)
        conn.executemany(
            """
            INSERT INTO melt_quotes (
                quote, method, request, checking_id, unit, amount, fee_reserve,
                created_time, paid_time, fee_paid, proof, state, expiry
            )
            VALUES (?, 'bolt11', ?, ?, 'sat', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    MELT_PAID_ID,
                    SAMPLE_BOLT11,
                    "11" * 32,
                    8,
                    2,
                    now - 500,
                    now - 490,
                    1,
                    "preimage-hex-01",
                    "PAID",
                    now + 3600,
                ),
                (
                    MELT_PENDING_ID,
                    "custom-ln-request-pending",
                    "22" * 32,
                    4,
                    1,
                    now - 200,
                    None,
                    None,
                    None,
                    "PENDING",
                    now + 3600,
                ),
                (
                    MELT_UNPAID_ID,
                    "custom-ln-request-unpaid",
                    "33" * 32,
                    16,
                    2,
                    now - 150,
                    None,
                    None,
                    None,
                    "UNPAID",
                    now + 3600,
                ),
                (
                    MELT_FAILED_ID,
                    "custom-ln-request-failed",
                    "44" * 32,
                    16,
                    2,
                    now - 120,
                    None,
                    None,
                    None,
                    "FAILED",
                    now + 3600,
                ),
            ],
        )

        # Promises: 3 signed (with explicit order_index 0, 1, 2) + 1 pending blinded message (c_ IS NULL)
        signed_promises: List[Tuple[int, str, str, str, int]] = [
            (4, sat_ks_id, make_pubkey_hex(201), make_pubkey_hex(301), 0),
            (8, sat_ks_id, make_pubkey_hex(202), make_pubkey_hex(302), 1),
            (2, usd_ks_id, make_pubkey_hex(203), make_pubkey_hex(303), 2),
        ]
        for amt, ks_id, b_hex, c_hex, order_idx in signed_promises:
            conn.execute(
                """
                INSERT INTO promises (amount, id, b_, c_, created, mint_quote, melt_quote, order_index)
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (amt, ks_id, b_hex, c_hex, now - 580, MQ_ISSUED_ID, order_idx),
            )
        pending_b = make_pubkey_hex(204)
        conn.execute(
            """
            INSERT INTO promises (amount, id, b_, c_, created, mint_quote, melt_quote, order_index)
            VALUES (2, ?, ?, NULL, ?, NULL, ?, 0)
            """,
            (sat_ks_id, pending_b, now - 200, MELT_PENDING_ID),
        )

        # Proofs: 2 SPENT (one with witness), 1 PENDING
        spent_secret_1 = "secret-spent-1"
        spent_y_1 = hash_to_curve(spent_secret_1.encode("utf-8")).hex()
        spent_secret_2 = "secret-spent-2"
        spent_y_2 = hash_to_curve(spent_secret_2.encode("utf-8")).hex()
        pending_secret_1 = "secret-pending-1"
        pending_y_1 = hash_to_curve(pending_secret_1.encode("utf-8")).hex()

        conn.executemany(
            """
            INSERT INTO proofs_used (amount, c, secret, y, id, witness, created, melt_quote)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    4,
                    make_pubkey_hex(401),
                    spent_secret_1,
                    spent_y_1,
                    sat_ks_id,
                    json.dumps({"signatures": ["ab" * 64]}),
                    now - 490,
                    MELT_PAID_ID,
                ),
                (
                    2,
                    make_pubkey_hex(402),
                    spent_secret_2,
                    spent_y_2,
                    usd_ks_id,
                    None,
                    now - 480,
                    None,
                ),
            ],
        )
        conn.execute(
            """
            INSERT INTO proofs_pending (amount, c, secret, y, id, witness, created, melt_quote)
            VALUES (4, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                make_pubkey_hex(403),
                pending_secret_1,
                pending_y_1,
                sat_ks_id,
                now - 200,
                MELT_PENDING_ID,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "sat_ks_id": sat_ks_id,
        "usd_ks_id": usd_ks_id,
        "signed_promises": signed_promises,
        "pending_b": pending_b,
        "spent_ys": [spent_y_1, spent_y_2],
        "pending_ys": [pending_y_1],
    }


@pytest.fixture
def standard_nutshell_db(tmp_path: pathlib.Path) -> Tuple[pathlib.Path, FixtureMeta]:
    db_path = tmp_path / "nutshell_mint.sqlite3"
    meta = populate_standard_nutshell_db(db_path)
    return db_path, meta
