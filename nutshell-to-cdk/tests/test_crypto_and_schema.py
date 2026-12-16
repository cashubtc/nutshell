"""Unit tests for cryptographic helpers and bundled CDK v0.18.0 schema migrations."""

from __future__ import annotations

import sqlite3

from coincurve import PrivateKey
from nutshell_to_cdk.crypto import (
    derive_keyset_id_v1,
    derive_keyset_pubkeys,
    derive_root_pubkey_hex,
    hash_to_curve,
    is_supported_keyset_id,
    normalize_hex_pubkey,
    seed_bytes_from_inputs,
    verify_keyset_id_from_pubkeys,
)
from nutshell_to_cdk.crypto import (
    derive_keyset_id_v2 as mig_derive_keyset_id_v2,
)
from nutshell_to_cdk.schema import init_cdk_sqlite_schema, list_cdk_migrations

from cashu.core.crypto import b_dhke
from cashu.core.crypto.keys import (
    derive_bip39_pubkey,
    derive_keys_from_seed,
    derive_keyset_id,
    derive_keyset_id_v2,
    derive_pubkeys,
)


def test_hash_to_curve_matches_nutshell() -> None:
    for msg in (b"hello", b"secret-1234", b""):
        expected = b_dhke.hash_to_curve(msg).format()
        assert hash_to_curve(msg) == expected


def test_normalize_hex_pubkey_compresses_uncompressed_and_strips_whitespace() -> None:
    priv = PrivateKey((42).to_bytes(32, "big"))
    compressed_hex = priv.public_key.format(compressed=True).hex()
    uncompressed_hex = priv.public_key.format(compressed=False).hex()

    # Canonical compressed key
    out, noncanonical = normalize_hex_pubkey(compressed_hex)
    assert out.hex() == compressed_hex
    assert noncanonical is False

    # Uncompressed 65-byte point (Nutshell m047 historical case)
    out2, noncanonical2 = normalize_hex_pubkey(f"  {uncompressed_hex.upper()}\n")
    assert out2.hex() == compressed_hex
    assert len(out2) == 33
    assert noncanonical2 is True


def test_root_pubkey_and_keyset_ids_match_nutshell() -> None:
    mnemonic = (
        "abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon about"
    )
    seed_bytes = seed_bytes_from_inputs(mnemonic=mnemonic)
    assert (
        derive_root_pubkey_hex(seed_bytes)
        == derive_bip39_pubkey(seed_bytes).format().hex()
    )

    amounts = [1 << i for i in range(64)]
    path = "m/0'/0'/0'"
    ns_privs = derive_keys_from_seed(seed_bytes, path, amounts)
    ns_pubs = derive_pubkeys(ns_privs, amounts)
    mig_pubs = derive_keyset_pubkeys(seed_bytes, path, amounts)

    assert derive_keyset_id(ns_pubs) == derive_keyset_id_v1(mig_pubs)
    assert derive_keyset_id_v2(
        ns_pubs, "sat", final_expiry=1800000000, input_fee_ppk=100
    ) == (
        mig_derive_keyset_id_v2(
            mig_pubs, "sat", final_expiry=1800000000, input_fee_ppk=100
        )
    )

    ok_v1, _ = verify_keyset_id_from_pubkeys(
        keyset_id=derive_keyset_id_v1(mig_pubs),
        pubkeys=mig_pubs,
        unit="sat",
    )
    assert ok_v1


def test_keyset_id_format_checks() -> None:
    assert is_supported_keyset_id("00ad268c4d1f5826")
    assert is_supported_keyset_id("01" + "ab" * 32)
    assert not is_supported_keyset_id("legacyBase64")
    assert not is_supported_keyset_id("00short")


def test_bundled_cdk_v0180_migrations_apply_cleanly_sqlite() -> None:
    sqlite_migs = list_cdk_migrations("sqlite")
    postgres_migs = list_cdk_migrations("postgres")
    assert len(sqlite_migs) == 51
    assert len(postgres_migs) == 28
    assert sqlite_migs[0][0] == "1_fix_sqlx_migration.sql"
    assert postgres_migs[0][0] == "1_initial.sql"
    assert postgres_migs[1][0] == "2_remove_request_lookup_kind_constraints.sql"

    conn = sqlite3.connect(":memory:")
    applied = init_cdk_sqlite_schema(conn)
    assert len(applied) == 51
    # Idempotent second run
    assert init_cdk_sqlite_schema(conn) == []
    conn.close()
