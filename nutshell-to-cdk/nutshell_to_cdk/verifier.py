"""Independent post-migration database and live-mint keyset verifiers."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx

from .crypto import (
    is_supported_keyset_id,
    normalize_hex_pubkey,
    verify_keyset_id_from_pubkeys,
)
from .migrator import parse_nutshell_version
from .models import (
    MIN_NUTSHELL_VERSION,
    DbEngine,
    KeysetTotals,
    VerificationReport,
)
from .readers import create_reader, detect_engine
from .schema import list_cdk_migrations


async def verify_migration(
    *,
    source: str,
    target: str,
    source_engine: Optional[DbEngine] = None,
    target_engine: Optional[DbEngine] = None,
    allow_orphans: bool = False,
    batch_size: int = 2000,
) -> VerificationReport:
    """Independently compare a Nutshell source DB against a migrated CDK v0.18.0 target DB."""
    reader = create_reader(source, source_engine)
    resolved_target_engine = detect_engine(target, target_engine)

    mismatches: List[str] = []
    checks: Dict[str, bool] = {}

    await reader.open()
    try:
        # Compute expected source metrics (respecting skipped/legacy keysets and dedup rules)
        raw_keysets = await reader.fetch_keysets()
        valid_ks_ids: Set[str] = set()
        for row in raw_keysets:
            ks_id = str(row["id"]).strip()
            dp = str(row.get("derivation_path") or "").strip()
            ver = parse_nutshell_version(row.get("version"))
            if not is_supported_keyset_id(ks_id) or not dp.startswith("m/"):
                continue
            if ver is not None and ver < MIN_NUTSHELL_VERSION:
                continue
            valid_ks_ids.add(ks_id)

        src_mint_quotes = 0
        src_mint_paid = 0
        src_mint_issued = 0
        async for batch in reader.iter_mint_quotes(batch_size):
            for row in batch:
                src_mint_quotes += 1
                state = str(row.get("state") or "UNPAID").strip().upper()
                amt = int(row["amount"]) if row.get("amount") is not None else 0
                paid_val = row.get("amount_paid")
                iss_val = row.get("amount_issued")
                ap = (
                    int(paid_val)
                    if paid_val is not None
                    else (amt if state in ("PAID", "ISSUED") else 0)
                )
                ai = (
                    int(iss_val)
                    if iss_val is not None
                    else (amt if state == "ISSUED" else 0)
                )
                src_mint_paid += ap
                src_mint_issued += ai

        src_melt_quotes = 0
        src_melt_by_state: Dict[str, int] = {"PAID": 0, "PENDING": 0, "UNPAID": 0}
        async for batch in reader.iter_melt_quotes(batch_size):
            for row in batch:
                src_melt_quotes += 1
                st = str(row.get("state") or "UNPAID").strip().upper()
                if st not in src_melt_by_state:
                    st = "UNPAID"
                src_melt_by_state[st] += 1

        src_issued_by_ks: Dict[str, int] = {}
        src_promises_signed = 0
        src_promises_pending = 0
        seen_b: Set[bytes] = set()
        async for batch in reader.iter_promises(batch_size):
            for row in batch:
                ks_id = str(row["id"]).strip()
                if ks_id not in valid_ks_ids:
                    if allow_orphans or not is_supported_keyset_id(ks_id):
                        continue
                    continue
                b_bytes, _ = normalize_hex_pubkey(str(row["b_"]))
                if b_bytes in seen_b:
                    continue
                seen_b.add(b_bytes)
                raw_c = row.get("c_")
                if raw_c is not None and str(raw_c).strip() != "":
                    src_promises_signed += 1
                    src_issued_by_ks[ks_id] = src_issued_by_ks.get(ks_id, 0) + int(
                        row["amount"]
                    )
                else:
                    src_promises_pending += 1

        src_redeemed_by_ks: Dict[str, int] = {}
        src_spent_count = 0
        src_pending_count = 0
        seen_y: Set[bytes] = set()

        from .migrator import _resolve_proof_y

        async for batch in reader.iter_proofs_used(batch_size):
            for row in batch:
                ks_id = str(row["id"]).strip()
                if ks_id not in valid_ks_ids:
                    continue
                y = _resolve_proof_y(row.get("y"), str(row["secret"]))
                if y in seen_y:
                    continue
                seen_y.add(y)
                src_spent_count += 1
                src_redeemed_by_ks[ks_id] = src_redeemed_by_ks.get(ks_id, 0) + int(
                    row["amount"]
                )

        async for batch in reader.iter_proofs_pending(batch_size):
            for row in batch:
                ks_id = str(row["id"]).strip()
                if ks_id not in valid_ks_ids:
                    continue
                y = _resolve_proof_y(row.get("y"), str(row["secret"]))
                if y in seen_y:
                    continue
                seen_y.add(y)
                src_pending_count += 1
    finally:
        await reader.close()

    # Query CDK target DB independently
    tgt = await _read_cdk_target_summary(target, resolved_target_engine)

    # Compare every invariant
    expected_migrations = len(list_cdk_migrations(resolved_target_engine))
    checks["migrations_complete"] = tgt["migrations_count"] >= expected_migrations
    if not checks["migrations_complete"]:
        mismatches.append(
            f"migrations count mismatch: target={tgt['migrations_count']} < expected={expected_migrations}"
        )

    checks["keysets_count"] = tgt["keysets_count"] == len(valid_ks_ids)
    if not checks["keysets_count"]:
        mismatches.append(
            f"keysets count mismatch: source={len(valid_ks_ids)}, target={tgt['keysets_count']}"
        )

    checks["keyset_epoch"] = tgt["keyset_epoch"] == len(valid_ks_ids)
    if not checks["keyset_epoch"]:
        mismatches.append(
            f"keyset_epoch mismatch: expected={len(valid_ks_ids)}, target={tgt['keyset_epoch']}"
        )

    checks["mint_quotes_count"] = tgt["mint_quotes_count"] == src_mint_quotes
    if not checks["mint_quotes_count"]:
        mismatches.append(
            f"mint_quotes count mismatch: source={src_mint_quotes}, target={tgt['mint_quotes_count']}"
        )

    checks["mint_quotes_accounting"] = (
        tgt["mint_amount_paid"] == src_mint_paid
        and tgt["mint_amount_issued"] == src_mint_issued
        and tgt["mint_payments_sum"] == src_mint_paid
        and tgt["mint_issued_sum"] == src_mint_issued
    )
    if not checks["mint_quotes_accounting"]:
        mismatches.append(
            f"mint_quote totals mismatch: source(paid={src_mint_paid}, issued={src_mint_issued}) "
            f"vs target(paid={tgt['mint_amount_paid']}, issued={tgt['mint_amount_issued']}, "
            f"payments_subtable={tgt['mint_payments_sum']}, issued_subtable={tgt['mint_issued_sum']})"
        )

    checks["melt_quotes_count"] = tgt["melt_quotes_count"] == src_melt_quotes
    if not checks["melt_quotes_count"]:
        mismatches.append(
            f"melt_quotes count mismatch: source={src_melt_quotes}, target={tgt['melt_quotes_count']}"
        )

    checks["melt_quotes_states"] = tgt["melt_by_state"] == src_melt_by_state
    if not checks["melt_quotes_states"]:
        mismatches.append(
            f"melt_quote state counts mismatch: source={src_melt_by_state}, target={tgt['melt_by_state']}"
        )

    checks["promises_signed_count"] = tgt["promises_signed"] == src_promises_signed
    if not checks["promises_signed_count"]:
        mismatches.append(
            f"signed blind_signature count mismatch: source={src_promises_signed}, target={tgt['promises_signed']}"
        )

    checks["promises_pending_count"] = tgt["promises_pending"] == src_promises_pending
    if not checks["promises_pending_count"]:
        mismatches.append(
            f"pending blind_signature count mismatch: source={src_promises_pending}, target={tgt['promises_pending']}"
        )

    checks["proofs_spent_count"] = tgt["proofs_spent"] == src_spent_count
    if not checks["proofs_spent_count"]:
        mismatches.append(
            f"SPENT proofs count mismatch: source={src_spent_count}, target={tgt['proofs_spent']}"
        )

    checks["proofs_pending_count"] = tgt["proofs_pending"] == src_pending_count
    if not checks["proofs_pending_count"]:
        mismatches.append(
            f"PENDING proofs count mismatch: source={src_pending_count}, target={tgt['proofs_pending']}"
        )

    src_totals: KeysetTotals = {
        ks_id: (src_issued_by_ks.get(ks_id, 0), src_redeemed_by_ks.get(ks_id, 0))
        for ks_id in sorted(valid_ks_ids)
    }
    tgt_totals: KeysetTotals = {
        ks_id: (
            tgt["issued_by_ks"].get(ks_id, 0),
            tgt["redeemed_by_ks"].get(ks_id, 0),
        )
        for ks_id in sorted(valid_ks_ids)
    }
    checks["per_keyset_liabilities"] = src_totals == tgt_totals
    if not checks["per_keyset_liabilities"]:
        mismatches.append(
            f"per-keyset issued/redeemed totals differ: source={src_totals}, target={tgt_totals}"
        )

    checks["keyset_amounts_table"] = all(
        tgt["keyset_amounts"].get(ks_id, (0, 0)) == tgt_totals[ks_id]
        for ks_id in valid_ks_ids
    )
    if not checks["keyset_amounts_table"]:
        mismatches.append(
            f"keyset_amounts aggregate table differs from actual rows: "
            f"keyset_amounts={tgt['keyset_amounts']}, actual={tgt_totals}"
        )

    return VerificationReport(
        passed=len(mismatches) == 0,
        checks=checks,
        mismatches=mismatches,
        keyset_totals_source=src_totals,
        keyset_totals_target=tgt_totals,
    )


async def _read_cdk_target_summary(target: str, engine: DbEngine) -> Dict[str, Any]:
    if engine == "sqlite":
        conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        try:

            def scalar(sql: str) -> int:
                row = conn.execute(sql).fetchone()
                return int(row[0] or 0) if row is not None else 0

            melt_by_state = {"PAID": 0, "PENDING": 0, "UNPAID": 0}
            for st, cnt in conn.execute(
                "SELECT state, COUNT(*) FROM melt_quote GROUP BY state"
            ):
                melt_by_state[str(st).upper()] = int(cnt)

            issued_by_ks = {
                str(ks): int(total)
                for ks, total in conn.execute(
                    "SELECT keyset_id, COALESCE(SUM(amount), 0) FROM blind_signature "
                    "WHERE c IS NOT NULL GROUP BY keyset_id"
                )
            }
            redeemed_by_ks = {
                str(ks): int(total)
                for ks, total in conn.execute(
                    "SELECT keyset_id, COALESCE(SUM(amount), 0) FROM proof "
                    "WHERE state = 'SPENT' GROUP BY keyset_id"
                )
            }
            keyset_amounts = {
                str(ks): (int(ti), int(tr))
                for ks, ti, tr in conn.execute(
                    "SELECT keyset_id, total_issued, total_redeemed FROM keyset_amounts"
                )
            }
            return {
                "migrations_count": scalar("SELECT COUNT(*) FROM migrations"),
                "keysets_count": scalar("SELECT COUNT(*) FROM keyset"),
                "keyset_epoch": scalar("SELECT epoch FROM keyset_epoch WHERE id = 0"),
                "mint_quotes_count": scalar("SELECT COUNT(*) FROM mint_quote"),
                "mint_amount_paid": scalar(
                    "SELECT COALESCE(SUM(amount_paid), 0) FROM mint_quote"
                ),
                "mint_amount_issued": scalar(
                    "SELECT COALESCE(SUM(amount_issued), 0) FROM mint_quote"
                ),
                "mint_payments_sum": scalar(
                    "SELECT COALESCE(SUM(amount), 0) FROM mint_quote_payments"
                ),
                "mint_issued_sum": scalar(
                    "SELECT COALESCE(SUM(amount), 0) FROM mint_quote_issued"
                ),
                "melt_quotes_count": scalar("SELECT COUNT(*) FROM melt_quote"),
                "melt_by_state": melt_by_state,
                "promises_signed": scalar(
                    "SELECT COUNT(*) FROM blind_signature WHERE c IS NOT NULL"
                ),
                "promises_pending": scalar(
                    "SELECT COUNT(*) FROM blind_signature WHERE c IS NULL"
                ),
                "proofs_spent": scalar(
                    "SELECT COUNT(*) FROM proof WHERE state = 'SPENT'"
                ),
                "proofs_pending": scalar(
                    "SELECT COUNT(*) FROM proof WHERE state = 'PENDING'"
                ),
                "issued_by_ks": issued_by_ks,
                "redeemed_by_ks": redeemed_by_ks,
                "keyset_amounts": keyset_amounts,
            }
        finally:
            conn.close()

    import asyncpg

    conn = await asyncpg.connect(target)
    try:

        async def scalar_pg(sql: str) -> int:
            val = await conn.fetchval(sql)
            return int(val or 0)

        melt_by_state = {"PAID": 0, "PENDING": 0, "UNPAID": 0}
        for row in await conn.fetch(
            "SELECT state, COUNT(*) AS cnt FROM melt_quote GROUP BY state"
        ):
            melt_by_state[str(row["state"]).upper()] = int(row["cnt"])

        issued_by_ks = {
            str(r["keyset_id"]): int(r["total"])
            for r in await conn.fetch(
                "SELECT keyset_id, COALESCE(SUM(amount), 0) AS total FROM blind_signature "
                "WHERE c IS NOT NULL GROUP BY keyset_id"
            )
        }
        redeemed_by_ks = {
            str(r["keyset_id"]): int(r["total"])
            for r in await conn.fetch(
                "SELECT keyset_id, COALESCE(SUM(amount), 0) AS total FROM proof "
                "WHERE state = 'SPENT' GROUP BY keyset_id"
            )
        }
        keyset_amounts = {
            str(r["keyset_id"]): (int(r["total_issued"]), int(r["total_redeemed"]))
            for r in await conn.fetch(
                "SELECT keyset_id, total_issued, total_redeemed FROM keyset_amounts"
            )
        }
        return {
            "migrations_count": await scalar_pg("SELECT COUNT(*) FROM migrations"),
            "keysets_count": await scalar_pg("SELECT COUNT(*) FROM keyset"),
            "keyset_epoch": await scalar_pg(
                "SELECT epoch FROM keyset_epoch WHERE id = 0"
            ),
            "mint_quotes_count": await scalar_pg("SELECT COUNT(*) FROM mint_quote"),
            "mint_amount_paid": await scalar_pg(
                "SELECT COALESCE(SUM(amount_paid), 0) FROM mint_quote"
            ),
            "mint_amount_issued": await scalar_pg(
                "SELECT COALESCE(SUM(amount_issued), 0) FROM mint_quote"
            ),
            "mint_payments_sum": await scalar_pg(
                "SELECT COALESCE(SUM(amount), 0) FROM mint_quote_payments"
            ),
            "mint_issued_sum": await scalar_pg(
                "SELECT COALESCE(SUM(amount), 0) FROM mint_quote_issued"
            ),
            "melt_quotes_count": await scalar_pg("SELECT COUNT(*) FROM melt_quote"),
            "melt_by_state": melt_by_state,
            "promises_signed": await scalar_pg(
                "SELECT COUNT(*) FROM blind_signature WHERE c IS NOT NULL"
            ),
            "promises_pending": await scalar_pg(
                "SELECT COUNT(*) FROM blind_signature WHERE c IS NULL"
            ),
            "proofs_spent": await scalar_pg(
                "SELECT COUNT(*) FROM proof WHERE state = 'SPENT'"
            ),
            "proofs_pending": await scalar_pg(
                "SELECT COUNT(*) FROM proof WHERE state = 'PENDING'"
            ),
            "issued_by_ks": issued_by_ks,
            "redeemed_by_ks": redeemed_by_ks,
            "keyset_amounts": keyset_amounts,
        }
    finally:
        await conn.close()


def verify_live_mint_keys(
    base_url: str, timeout: float = 15.0
) -> Tuple[bool, List[str]]:
    """Fetch `/v1/keysets` and `/v1/keys/{id}` and re-hash every keyset against NUT-02."""
    url = base_url.rstrip("/")
    errors: List[str] = []
    with httpx.Client(timeout=timeout) as client:
        ks_resp = client.get(f"{url}/v1/keysets")
        ks_resp.raise_for_status()
        keysets = ks_resp.json().get("keysets", [])
        if not keysets:
            return False, ["Mint returned zero keysets from /v1/keysets"]

        for ks in keysets:
            ks_id = ks["id"]
            unit = ks["unit"]
            fee_ppk = int(ks.get("input_fee_ppk") or 0)
            final_expiry = ks.get("final_expiry")
            keys_resp = client.get(f"{url}/v1/keys/{ks_id}")
            keys_resp.raise_for_status()
            keyset_entries = keys_resp.json().get("keysets", [])
            if not keyset_entries:
                errors.append(
                    f"Keyset {ks_id}: /v1/keys/{ks_id} returned no keyset entries"
                )
                continue
            raw_keys = keyset_entries[0].get("keys", {})
            pubkeys = {
                int(amt): normalize_hex_pubkey(pk_hex)[0]
                for amt, pk_hex in raw_keys.items()
            }
            ok, expected = verify_keyset_id_from_pubkeys(
                keyset_id=ks_id,
                pubkeys=pubkeys,
                unit=unit,
                input_fee_ppk=fee_ppk,
                final_expiry=int(final_expiry) if final_expiry is not None else None,
            )
            if not ok:
                errors.append(
                    f"Keyset {ks_id} (unit={unit}, keys={len(pubkeys)}) hash mismatch: "
                    f"re-hashed to {expected}"
                )

    return len(errors) == 0, errors
