"""Read-only preflight diagnostics for a Nutshell mint database."""

from __future__ import annotations

from typing import Optional, Set

from .crypto import is_supported_keyset_id, normalize_hex_pubkey
from .migrator import (
    normalize_lookup_id,
    parse_amounts,
    parse_nutshell_version,
)
from .models import (
    INT4_MAX,
    MAX_NUTSHELL_SCHEMA_VERSION,
    MAX_NUTSHELL_VERSION,
    MIN_NUTSHELL_SCHEMA_VERSION,
    MIN_NUTSHELL_VERSION,
    DbEngine,
    PreflightReport,
)
from .readers import create_reader, parse_timestamp


async def run_preflight(
    source: str, source_engine: Optional[DbEngine] = None, batch_size: int = 2000
) -> PreflightReport:
    """Inspect a Nutshell DB read-only and report all migration hazards (no secrets leaked)."""
    reader = create_reader(source, source_engine)
    await reader.open()
    try:
        schema_version = await reader.get_schema_version()
        report = PreflightReport(engine=reader.engine, schema_version=schema_version)

        if not (
            MIN_NUTSHELL_SCHEMA_VERSION <= schema_version <= MAX_NUTSHELL_SCHEMA_VERSION
        ):
            report.blockers.append(
                f"Schema version {schema_version} is outside supported range "
                f"{MIN_NUTSHELL_SCHEMA_VERSION}..{MAX_NUTSHELL_SCHEMA_VERSION} "
                "(use --allow-unknown-schema after auditing)."
            )

        # Inspect keysets
        raw_keysets = await reader.fetch_keysets()
        report.total_keysets = len(raw_keysets)
        valid_ks_ids: Set[str] = set()
        versions_seen: Set[str] = set()

        for row in raw_keysets:
            ks_id = str(row["id"]).strip()
            dp = str(row.get("derivation_path") or "").strip()
            ver_str = str(row.get("version") or "").strip()
            if ver_str:
                versions_seen.add(ver_str)
            parsed_ver = parse_nutshell_version(ver_str)

            supported = True
            if not is_supported_keyset_id(ks_id) or not dp.startswith("m/"):
                supported = False
            elif parsed_ver is not None and parsed_ver < MIN_NUTSHELL_VERSION:
                supported = False
            elif parsed_ver is not None and parsed_ver > MAX_NUTSHELL_VERSION:
                report.blockers.append(
                    f"Keyset {ks_id} reports unsupported Nutshell version {ver_str}."
                )
                supported = False

            if supported:
                report.supported_keysets += 1
                valid_ks_ids.add(ks_id)
                _, was_empty = parse_amounts(row.get("amounts"))
                if was_empty:
                    report.empty_amounts_keysets.append(ks_id)
            else:
                report.unsupported_keysets.append(ks_id)

        report.keyset_versions = sorted(versions_seen)
        if report.supported_keysets == 0:
            report.blockers.append(
                "No CDK-compatible keysets found in source database."
            )
        if report.unsupported_keysets:
            report.warnings.append(
                f"{len(report.unsupported_keysets)} legacy/pre-0.15 keyset(s) will be skipped."
            )
        if report.empty_amounts_keysets:
            report.warnings.append(
                f"{len(report.empty_amounts_keysets)} keyset(s) have empty amounts "
                "(will be repaired to 2^0..2^63)."
            )

        # Inspect mint quotes
        seen_mint_lookups: Set[str] = set()
        seen_mint_requests: Set[str] = set()
        async for batch in reader.iter_mint_quotes(batch_size):
            for row in batch:
                report.mint_quotes += 1
                if row.get("state") is None:
                    report.null_mint_quote_states += 1
                quote_id = str(row["quote"]).strip()
                lookup_id, was_placeholder = normalize_lookup_id(
                    row.get("checking_id"), quote_id
                )
                if was_placeholder:
                    report.placeholder_mint_lookup_ids += 1
                if lookup_id in seen_mint_lookups:
                    report.duplicate_mint_lookup_ids += 1
                else:
                    seen_mint_lookups.add(lookup_id)
                req = str(row.get("request") or "")
                if req in seen_mint_requests:
                    report.duplicate_mint_requests += 1
                else:
                    seen_mint_requests.add(req)

        # Inspect melt quotes
        seen_active_melt_lookups: Set[str] = set()
        dup_active_melt_set: Set[str] = set()
        async for batch in reader.iter_melt_quotes(batch_size):
            for row in batch:
                report.melt_quotes += 1
                if row.get("state") is None:
                    report.null_melt_quote_states += 1
                quote_id = str(row["quote"]).strip()
                lookup_id, was_placeholder = normalize_lookup_id(
                    row.get("checking_id"), quote_id
                )
                if was_placeholder:
                    report.placeholder_melt_lookup_ids += 1
                state = str(row.get("state") or "UNPAID").strip().upper()
                if state in ("PAID", "PENDING"):
                    if lookup_id in seen_active_melt_lookups:
                        dup_active_melt_set.add(lookup_id)
                    else:
                        seen_active_melt_lookups.add(lookup_id)
                expiry_raw = row.get("expiry")
                if expiry_raw is not None and str(expiry_raw).strip() != "":
                    if parse_timestamp(expiry_raw, default=0) > INT4_MAX:
                        report.y2038_melt_expiries += 1

        report.duplicate_active_melt_lookup_ids = sorted(dup_active_melt_set)

        # Inspect promises
        async for batch in reader.iter_promises(batch_size):
            for row in batch:
                ks_id = str(row["id"]).strip()
                if (
                    ks_id not in valid_ks_ids
                    and ks_id not in report.unsupported_keysets
                ):
                    report.orphan_promises += 1
                raw_c = row.get("c_")
                if raw_c is not None and str(raw_c).strip() != "":
                    report.promises_signed += 1
                else:
                    report.promises_pending += 1
                raw_b = row.get("b_")
                if raw_b is not None and str(raw_b).strip() != "":
                    try:
                        _, noncanonical = normalize_hex_pubkey(str(raw_b))
                        if noncanonical:
                            report.uncompressed_or_spaced_b += 1
                    except Exception:
                        report.blockers.append(
                            f"Unparseable b_ in promises on keyset {ks_id}."
                        )

        # Inspect spent and pending proofs
        spent_secrets: Set[str] = set()
        async for batch in reader.iter_proofs_used(batch_size):
            for row in batch:
                report.proofs_spent += 1
                ks_id = str(row["id"]).strip()
                if (
                    ks_id not in valid_ks_ids
                    and ks_id not in report.unsupported_keysets
                ):
                    report.orphan_proofs += 1
                spent_secrets.add(str(row["secret"]))
                raw_c = row.get("c")
                if raw_c is None or str(raw_c).strip() == "":
                    report.spent_proofs_empty_c += 1

        async for batch in reader.iter_proofs_pending(batch_size):
            for row in batch:
                report.proofs_pending += 1
                ks_id = str(row["id"]).strip()
                if (
                    ks_id not in valid_ks_ids
                    and ks_id not in report.unsupported_keysets
                ):
                    report.orphan_proofs += 1
                if str(row["secret"]) in spent_secrets:
                    report.proofs_in_both_tables += 1
                raw_c = row.get("c")
                if raw_c is None or str(raw_c).strip() == "":
                    report.pending_proofs_empty_c += 1

        # Summarize actionable flags
        if report.spent_proofs_empty_c > 0:
            report.warnings.append(
                f"{report.spent_proofs_empty_c} spent proof(s) have empty C (nutshell#1199); "
                "pass --allow-empty-c when migrating."
            )
        if report.pending_proofs_empty_c > 0:
            report.blockers.append(
                f"{report.pending_proofs_empty_c} pending proof(s) have empty C; "
                "settle or remove them before migrating."
            )
        if report.orphan_promises > 0 or report.orphan_proofs > 0:
            report.warnings.append(
                f"Orphan rows referencing missing keysets: {report.orphan_promises} promises, "
                f"{report.orphan_proofs} proofs (pass --allow-orphans to skip)."
            )
        if report.proofs_in_both_tables > 0:
            report.warnings.append(
                f"{report.proofs_in_both_tables} proof(s) appear in both proofs_used and "
                "proofs_pending (will be deduplicated with SPENT winning)."
            )
        if report.uncompressed_or_spaced_b > 0:
            report.warnings.append(
                f"{report.uncompressed_or_spaced_b} promise(s) have non-canonical/uncompressed b_ "
                "(will be normalized to 33-byte compressed pubkeys)."
            )
        if report.duplicate_active_melt_lookup_ids:
            report.blockers.append(
                f"{len(report.duplicate_active_melt_lookup_ids)} duplicate PAID/PENDING melt "
                "checking_id(s) found (resolve before migrating or pass --deduplicate-quotes)."
            )
        if report.duplicate_mint_lookup_ids > 0 or report.duplicate_mint_requests > 0:
            report.blockers.append(
                f"Duplicate mint quote identifiers ({report.duplicate_mint_lookup_ids} lookup IDs, "
                f"{report.duplicate_mint_requests} requests); pass --deduplicate-quotes or clean source."
            )
        if report.y2038_melt_expiries > 0:
            report.warnings.append(
                f"{report.y2038_melt_expiries} melt quote(s) exceed Y2038 int4 expiry (will be clamped)."
            )

        return report
    finally:
        await reader.close()
