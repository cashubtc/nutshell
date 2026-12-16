"""Core Nutshell 1.0.0 (schema 38-47) -> CDK v0.18.0 migration orchestrator."""

from __future__ import annotations

import json
import re
from typing import Any, List, Optional, Set, Tuple

import bolt11

from .crypto import (
    SECP256K1_GENERATOR_BYTES,
    derive_keyset_pubkeys,
    derive_root_pubkey_hex,
    hash_to_curve,
    is_supported_keyset_id,
    is_valid_hex64,
    normalize_hex_pubkey,
    seed_bytes_from_inputs,
    verify_keyset_id_from_pubkeys,
)
from .models import (
    INT4_MAX,
    MAX_NUTSHELL_SCHEMA_VERSION,
    MAX_NUTSHELL_VERSION,
    MIN_NUTSHELL_SCHEMA_VERSION,
    MIN_NUTSHELL_VERSION,
    KeysetRecord,
    MeltQuoteRecord,
    MeltQuoteState,
    MigrationOptions,
    MigrationReport,
    MintQuoteRecord,
    MintQuoteState,
    PromiseRecord,
    ProofRecord,
)
from .readers import NutshellReader, RawRow, create_reader, parse_timestamp
from .writers import CdkWriter, create_writer

DEFAULT_NUTSHELL_AMOUNTS: List[int] = [1 << i for i in range(64)]

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_PLACEHOLDER_LOOKUP_VALUES = {"", "none", "null"}


def parse_nutshell_version(raw: Optional[str]) -> Optional[Tuple[int, int, int]]:
    """Extract (major, minor, patch) from strings like '0.22.1' or 'nutshell/1.0.0'."""
    if not raw:
        return None
    match = _VERSION_RE.search(str(raw).strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_issuer_version(raw: Optional[str]) -> Optional[str]:
    """Normalize Nutshell keyset version to CDK `IssuerVersion` ('nutshell/X.Y.Z')."""
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    parsed = parse_nutshell_version(text)
    if parsed is None:
        return None
    impl = "nutshell"
    if "/" in text:
        prefix = text.split("/", 1)[0].strip().lower()
        if prefix:
            impl = prefix
    return f"{impl}/{parsed[0]}.{parsed[1]}.{parsed[2]}"


def parse_derivation_path_index(derivation_path: str) -> int:
    """Extract the final path index (stripping hardened apostrophe) for CDK."""
    parts = [p for p in derivation_path.strip().split("/") if p]
    if not parts:
        return 0
    last = parts[-1].rstrip("'hH")
    try:
        return int(last)
    except ValueError:
        return 0


def parse_amounts(raw: Any) -> Tuple[List[int], bool]:
    """Parse Nutshell keyset amounts JSON; fall back to 64 powers of 2 if empty."""
    if raw is None:
        return list(DEFAULT_NUTSHELL_AMOUNTS), True
    if isinstance(raw, list):
        parsed = [int(x) for x in raw]
        return (parsed, False) if parsed else (list(DEFAULT_NUTSHELL_AMOUNTS), True)
    text = str(raw).strip()
    if not text or text == "[]":
        return list(DEFAULT_NUTSHELL_AMOUNTS), True
    try:
        loaded = json.loads(text)
        if isinstance(loaded, list) and loaded:
            return [int(x) for x in loaded], False
    except (ValueError, TypeError):
        pass
    return list(DEFAULT_NUTSHELL_AMOUNTS), True


def normalize_lookup_id(raw: Optional[str], fallback_quote_id: str) -> Tuple[str, bool]:
    """Replace NULL/empty/'None'/'null' checking_id with quote ID."""
    if raw is None:
        return fallback_quote_id, True
    text = str(raw).strip()
    if text.lower() in _PLACEHOLDER_LOOKUP_VALUES:
        return fallback_quote_id, True
    return text, False


def lookup_id_kind(lookup_id: str) -> str:
    """Map lookup_id to CDK PaymentIdentifier kind ('payment_hash' or 'custom')."""
    return "payment_hash" if is_valid_hex64(lookup_id) else "custom"


def clamp_int4(value: int) -> int:
    """Clamp Unix timestamp to PostgreSQL int4 ceiling (Y2038) for CDK compatibility."""
    return max(0, min(int(value), INT4_MAX))


def format_melt_request_json(request_str: str, method: str) -> str:
    """Serialize a Nutshell melt request as CDK `MeltPaymentRequest` JSON."""
    method_lower = (method or "bolt11").strip().lower()
    req = (request_str or "").strip()
    if method_lower == "bolt11":
        try:
            decoded = bolt11.decode(req)
            if decoded.signature is not None:
                recovered = decoded.signature.recover_public_key()
                if decoded.payee and not decoded.signature.verify(decoded.payee):
                    raise ValueError("BOLT11 signature does not match payee")
                if recovered is not None:
                    return json.dumps(
                        {"Bolt11": {"bolt11": req}}, separators=(",", ":")
                    )
        except Exception:
            pass
    if method_lower == "bolt12" and req.lower().startswith("lno"):
        return json.dumps({"Bolt12": {"offer": req}}, separators=(",", ":"))
    return json.dumps(
        {"Custom": {"method": method_lower or "bolt11", "request": req}},
        separators=(",", ":"),
    )


def _convert_keyset_row(
    row: RawRow, warnings: List[str]
) -> Tuple[Optional[KeysetRecord], Optional[str]]:
    """Validate and convert a Nutshell keysets row; returns (record, skip_reason)."""
    keyset_id = str(row["id"]).strip()
    derivation_path = str(row.get("derivation_path") or "").strip()
    raw_version = row.get("version")

    if not is_supported_keyset_id(keyset_id):
        return None, f"legacy/non-hex keyset id '{keyset_id}'"

    if not derivation_path.startswith("m/"):
        return (
            None,
            f"non-BIP32 derivation_path '{derivation_path}' on keyset '{keyset_id}'",
        )

    parsed_ver = parse_nutshell_version(raw_version)
    if parsed_ver is not None:
        if parsed_ver < MIN_NUTSHELL_VERSION:
            return (
                None,
                f"pre-0.15.0 keyset '{keyset_id}' (version {raw_version}); derivation incompatible with CDK",
            )
        if parsed_ver > MAX_NUTSHELL_VERSION:
            raise ValueError(
                f"Unsupported Nutshell keyset version '{raw_version}' on keyset '{keyset_id}'. "
                "Maximum supported version is 1.0.x."
            )

    amounts, was_empty = parse_amounts(row.get("amounts"))
    if was_empty:
        warnings.append(
            f"Keyset {keyset_id} had empty amounts; repaired to 64 powers of two (2^0..2^63)."
        )

    valid_from = clamp_int4(parse_timestamp(row.get("valid_from"), default=0))

    # CDK maps DB column `valid_to` to `MintKeySetInfo.final_expiry`.
    final_expiry_raw = row.get("final_expiry")
    valid_to: Optional[int] = None
    if final_expiry_raw is not None and str(final_expiry_raw).strip() != "":
        parsed_fe = parse_timestamp(final_expiry_raw, default=0)
        if parsed_fe > 0:
            valid_to = clamp_int4(parsed_fe)

    raw_active = row.get("active")
    if isinstance(raw_active, bool):
        active = raw_active
    elif isinstance(raw_active, (int, float)):
        active = bool(int(raw_active))
    elif isinstance(raw_active, str):
        active = raw_active.strip().lower() in ("1", "true", "t", "yes")
    else:
        active = False

    unit = str(row.get("unit") or "sat").strip().lower()
    input_fee_ppk = int(row.get("input_fee_ppk") or 0)

    record = KeysetRecord(
        id=keyset_id,
        unit=unit,
        active=active,
        valid_from=valid_from,
        valid_to=valid_to,
        derivation_path=derivation_path,
        derivation_path_index=parse_derivation_path_index(derivation_path),
        amounts=amounts,
        input_fee_ppk=input_fee_ppk,
        issuer_version=format_issuer_version(raw_version),
    )
    return record, None


def _convert_mint_quote_row(
    row: RawRow,
    seen_lookup_ids: Set[str],
    seen_requests: Set[str],
    deduplicate: bool,
    warnings: List[str],
) -> MintQuoteRecord:
    quote_id = str(row["quote"]).strip()
    method = str(row.get("method") or "bolt11").strip().lower()
    request = str(row.get("request") or "")
    unit = str(row.get("unit") or "sat").strip().lower()
    amount = int(row["amount"]) if row.get("amount") is not None else None
    created_time = clamp_int4(parse_timestamp(row.get("created_time"), default=0))
    paid_time_raw = row.get("paid_time")
    paid_time = (
        clamp_int4(parse_timestamp(paid_time_raw, default=0))
        if paid_time_raw is not None and str(paid_time_raw).strip() != ""
        else None
    )
    issued_time_raw = row.get("issued_time")
    issued_time = (
        clamp_int4(parse_timestamp(issued_time_raw, default=0))
        if issued_time_raw is not None and str(issued_time_raw).strip() != ""
        else None
    )
    updated_at_raw = row.get("updated_at")
    updated_at = (
        clamp_int4(parse_timestamp(updated_at_raw, default=created_time))
        if updated_at_raw is not None and str(updated_at_raw).strip() != ""
        else created_time
    )
    last_checked_raw = row.get("last_checked")
    last_checked = (
        clamp_int4(parse_timestamp(last_checked_raw, default=0))
        if last_checked_raw is not None and str(last_checked_raw).strip() != ""
        else 0
    )

    expiry = clamp_int4(created_time + 86400)

    lookup_id, _ = normalize_lookup_id(row.get("checking_id"), quote_id)
    if lookup_id in seen_lookup_ids:
        if deduplicate:
            warnings.append(
                f"Duplicate mint_quote checking_id '{lookup_id}' on quote {quote_id}; "
                "remapped to quote ID."
            )
            lookup_id = quote_id
        else:
            raise ValueError(
                f"Duplicate mint_quote checking_id '{lookup_id}' (quote {quote_id}). "
                "Re-run with --deduplicate-quotes or clean duplicates first."
            )
    seen_lookup_ids.add(lookup_id)

    if request in seen_requests:
        if deduplicate:
            warnings.append(
                f"Duplicate mint_quote request on quote {quote_id}; suffixed for CDK uniqueness."
            )
            request = f"{request}#dup-{quote_id}"
        else:
            raise ValueError(
                f"Duplicate mint_quote request on quote {quote_id}. "
                "CDK enforces UNIQUE(request). Re-run with --deduplicate-quotes."
            )
    seen_requests.add(request)

    raw_state = str(row.get("state") or "UNPAID").strip().upper()
    state: MintQuoteState
    if raw_state == "ISSUED":
        state = "ISSUED"
    elif raw_state == "PAID":
        state = "PAID"
    else:
        state = "UNPAID"

    explicit_paid = row.get("amount_paid")
    explicit_issued = row.get("amount_issued")
    base_amt = amount or 0

    if explicit_paid is not None:
        amount_paid = int(explicit_paid)
    elif state in ("PAID", "ISSUED"):
        amount_paid = base_amt
    else:
        amount_paid = 0

    if explicit_issued is not None:
        amount_issued = int(explicit_issued)
    elif state == "ISSUED":
        amount_issued = base_amt
    else:
        amount_issued = 0

    pubkey_raw = row.get("pubkey")
    pubkey: Optional[str] = None
    if pubkey_raw is not None and str(pubkey_raw).strip():
        pk_bytes, _ = normalize_hex_pubkey(str(pubkey_raw))
        pubkey = pk_bytes.hex()

    return MintQuoteRecord(
        id=quote_id,
        amount=amount,
        unit=unit,
        request=request,
        expiry=expiry,
        request_lookup_id=lookup_id,
        request_lookup_id_kind=lookup_id_kind(lookup_id),
        pubkey=pubkey,
        created_time=created_time,
        paid_time=paid_time,
        issued_time=issued_time,
        updated_at=updated_at,
        last_checked=last_checked,
        amount_paid=amount_paid,
        amount_issued=amount_issued,
        payment_method=method,
        state=state,
    )


def _convert_melt_quote_row(
    row: RawRow,
    seen_active_lookup_ids: Set[str],
    deduplicate: bool,
    warnings: List[str],
) -> MeltQuoteRecord:
    quote_id = str(row["quote"]).strip()
    method = str(row.get("method") or "bolt11").strip().lower()
    request_str = str(row.get("request") or "")
    unit = str(row.get("unit") or "sat").strip().lower()
    amount = int(row["amount"])
    fee_reserve = int(row.get("fee_reserve") or 0)
    created_time = clamp_int4(parse_timestamp(row.get("created_time"), default=0))
    paid_time_raw = row.get("paid_time")
    paid_time = (
        clamp_int4(parse_timestamp(paid_time_raw, default=0))
        if paid_time_raw is not None and str(paid_time_raw).strip() != ""
        else None
    )
    expiry_raw = row.get("expiry")
    if expiry_raw is not None and str(expiry_raw).strip() != "":
        expiry = clamp_int4(parse_timestamp(expiry_raw, default=created_time + 86400))
    else:
        expiry = clamp_int4(created_time + 86400)

    raw_state = str(row.get("state") or "UNPAID").strip().upper()
    state: MeltQuoteState
    if raw_state == "PAID":
        state = "PAID"
    elif raw_state == "PENDING":
        state = "PENDING"
    else:
        # CDK melt_quote schema has no FAILED state; FAILED/NULL map to UNPAID.
        state = "UNPAID"

    lookup_id, _ = normalize_lookup_id(row.get("checking_id"), quote_id)
    if state in ("PAID", "PENDING"):
        if lookup_id in seen_active_lookup_ids:
            if deduplicate:
                warnings.append(
                    f"Duplicate {state} melt_quote checking_id '{lookup_id}' on quote {quote_id}; "
                    "remapped to unique ID."
                )
                lookup_id = f"{lookup_id}-dup-{quote_id}"
            else:
                raise ValueError(
                    f"Multiple PAID/PENDING melt quotes share checking_id '{lookup_id}' "
                    f"(offending quote: {quote_id}). Resolve duplicates or pass --deduplicate-quotes."
                )
        seen_active_lookup_ids.add(lookup_id)

    proof_val = row.get("proof")
    payment_proof = (
        str(proof_val) if proof_val is not None and str(proof_val) != "" else None
    )

    return MeltQuoteRecord(
        id=quote_id,
        unit=unit,
        amount=amount,
        request_json=format_melt_request_json(request_str, method),
        fee_reserve=fee_reserve,
        expiry=expiry,
        state=state,
        payment_proof=payment_proof,
        request_lookup_id=lookup_id,
        request_lookup_id_kind=lookup_id_kind(lookup_id),
        created_time=created_time,
        paid_time=paid_time,
        payment_method=method,
    )


async def migrate_database(options: MigrationOptions) -> MigrationReport:
    """Run an offline, atomic migration from a Nutshell DB to a fresh CDK v0.18.0 DB."""
    reader: NutshellReader = create_reader(options.source, options.source_engine)
    writer: CdkWriter = create_writer(options.target, options.target_engine)

    await reader.open()
    try:
        schema_version = await reader.get_schema_version()
        if not (
            MIN_NUTSHELL_SCHEMA_VERSION <= schema_version <= MAX_NUTSHELL_SCHEMA_VERSION
        ):
            if not options.allow_unknown_schema:
                raise ValueError(
                    f"Unsupported Nutshell mint schema version {schema_version}. "
                    f"Supported range is {MIN_NUTSHELL_SCHEMA_VERSION}..{MAX_NUTSHELL_SCHEMA_VERSION}. "
                    "Pass --allow-unknown-schema to override."
                )

        report = MigrationReport(
            source_engine=reader.engine,
            target_engine=writer.engine,
            source_schema_version=schema_version,
        )
        if not (
            MIN_NUTSHELL_SCHEMA_VERSION <= schema_version <= MAX_NUTSHELL_SCHEMA_VERSION
        ):
            report.warnings.append(
                f"Proceeding with unrecognized Nutshell schema version {schema_version}."
            )

        # Resolve optional mint root pubkey (seeds kv_store so stock CDK v0.18.x
        # accepts `cdk-mintd config init --existing-mint` with zero patches).
        seed_bytes: Optional[bytes] = None
        root_pubkey_hex: Optional[str] = None
        if options.mnemonic or options.seed:
            seed_bytes = seed_bytes_from_inputs(
                mnemonic=options.mnemonic, seed=options.seed
            )
            root_pubkey_hex = derive_root_pubkey_hex(seed_bytes)
            if options.mint_pubkey:
                supplied_hex = normalize_hex_pubkey(options.mint_pubkey)[0].hex()
                if supplied_hex != root_pubkey_hex:
                    raise ValueError(
                        "Supplied --mint-pubkey does not match root pubkey derived from seed/mnemonic."
                    )
        elif options.mint_pubkey:
            root_pubkey_hex = normalize_hex_pubkey(options.mint_pubkey)[0].hex()

        # 1. Read & validate keysets
        raw_keysets = await reader.fetch_keysets()
        valid_keysets: List[KeysetRecord] = []
        valid_keyset_ids: Set[str] = set()
        skipped_keyset_ids: Set[str] = set()

        for row in raw_keysets:
            ks_record, skip_reason = _convert_keyset_row(row, report.warnings)
            if ks_record is None:
                ks_id = str(row["id"]).strip()
                skipped_keyset_ids.add(ks_id)
                report.keysets_skipped.append(ks_id)
                report.warnings.append(f"Skipped keyset {ks_id}: {skip_reason}")
                continue
            valid_keysets.append(ks_record)
            valid_keyset_ids.add(ks_record.id)

        if not valid_keysets:
            raise ValueError(
                "No CDK-compatible keysets found in Nutshell source database."
            )

        # Optional seed -> keyset ID verification
        if seed_bytes is not None and options.verify_seed:
            matched_any = False
            for ks in valid_keysets:
                derived = derive_keyset_pubkeys(
                    seed_bytes, ks.derivation_path, ks.amounts
                )
                ok, expected = verify_keyset_id_from_pubkeys(
                    keyset_id=ks.id,
                    pubkeys=derived,
                    unit=ks.unit,
                    input_fee_ppk=ks.input_fee_ppk,
                    final_expiry=ks.valid_to,
                )
                if ok:
                    matched_any = True
                else:
                    report.warnings.append(
                        f"Keyset {ks.id} ({ks.derivation_path}) did not match derived ID {expected} "
                        "(normal if keyset came from an earlier rotated seed)."
                    )
            if not matched_any:
                raise ValueError(
                    "Provided mnemonic/seed did not match ANY keyset in the Nutshell database. "
                    "Double-check whether this mint used MINT_MNEMONIC or MINT_PRIVATE_KEY "
                    "(or pass --no-verify-seed to bypass)."
                )
            report.seed_verified = True

        # Open fresh target DB and run entire migration inside a single transaction.
        await writer.open_and_initialize()
        try:
            # 1. Write keysets
            await writer.write_keysets(valid_keysets)
            report.keysets_migrated = len(valid_keysets)

            # 2. Stream & write mint quotes
            seen_mint_lookups: Set[str] = set()
            seen_mint_requests: Set[str] = set()
            async for batch in reader.iter_mint_quotes(options.batch_size):
                converted_mint = [
                    _convert_mint_quote_row(
                        row,
                        seen_mint_lookups,
                        seen_mint_requests,
                        options.deduplicate_quotes,
                        report.warnings,
                    )
                    for row in batch
                ]
                pay_cnt, iss_cnt = await writer.write_mint_quotes(converted_mint)
                report.mint_quotes_migrated += len(converted_mint)
                report.mint_quote_payments_inserted += pay_cnt
                report.mint_quote_issued_inserted += iss_cnt

            # 3. Stream & write melt quotes
            seen_active_melt_lookups: Set[str] = set()
            async for batch in reader.iter_melt_quotes(options.batch_size):
                converted_melt = [
                    _convert_melt_quote_row(
                        row,
                        seen_active_melt_lookups,
                        options.deduplicate_quotes,
                        report.warnings,
                    )
                    for row in batch
                ]
                await writer.write_melt_quotes(converted_melt)
                report.melt_quotes_migrated += len(converted_melt)

            # 4. Stream & write promises (signed & pending blinded messages)
            seen_blinded_messages: Set[bytes] = set()
            async for batch in reader.iter_promises(options.batch_size):
                out_promises: List[PromiseRecord] = []
                for row in batch:
                    ks_id = str(row["id"]).strip()
                    if ks_id in skipped_keyset_ids:
                        report.promises_skipped += 1
                        continue
                    if ks_id not in valid_keyset_ids:
                        if options.allow_orphans:
                            report.promises_skipped += 1
                            continue
                        raise ValueError(
                            f"Orphan promise references unknown keyset '{ks_id}'. "
                            "Pass --allow-orphans to skip orphaned rows."
                        )

                    raw_b = row.get("b_")
                    if raw_b is None or not str(raw_b).strip():
                        raise ValueError(f"Promise on keyset {ks_id} has empty b_")
                    b_bytes, was_noncanonical = normalize_hex_pubkey(str(raw_b))
                    if was_noncanonical:
                        report.uncompressed_b_normalized += 1

                    if b_bytes in seen_blinded_messages:
                        report.warnings.append(
                            f"Duplicate blinded_message {b_bytes.hex()} in promises; skipping duplicate."
                        )
                        report.promises_skipped += 1
                        continue
                    seen_blinded_messages.add(b_bytes)

                    raw_c = row.get("c_")
                    c_bytes: Optional[bytes] = None
                    if raw_c is not None and str(raw_c).strip() != "":
                        c_bytes, _ = normalize_hex_pubkey(str(raw_c))

                    created_time = clamp_int4(
                        parse_timestamp(row.get("created"), default=0)
                    )
                    signed_time = created_time if c_bytes is not None else None

                    dleq_e_raw = row.get("dleq_e")
                    dleq_s_raw = row.get("dleq_s")
                    dleq_e = (
                        str(dleq_e_raw).strip()
                        if dleq_e_raw is not None
                        and is_valid_hex64(str(dleq_e_raw).strip())
                        else None
                    )
                    dleq_s = (
                        str(dleq_s_raw).strip()
                        if dleq_s_raw is not None
                        and is_valid_hex64(str(dleq_s_raw).strip())
                        else None
                    )
                    if (dleq_e is None) != (dleq_s is None):
                        dleq_e, dleq_s = None, None

                    quote_id = row.get("mint_quote") or row.get("melt_quote")
                    quote_id_str = (
                        str(quote_id).strip()
                        if quote_id is not None and str(quote_id).strip() != ""
                        else None
                    )
                    order_index = int(row.get("order_index") or 0)

                    out_promises.append(
                        PromiseRecord(
                            blinded_message=b_bytes,
                            amount=int(row["amount"]),
                            keyset_id=ks_id,
                            c=c_bytes,
                            dleq_e=dleq_e,
                            dleq_s=dleq_s,
                            quote_id=quote_id_str,
                            created_time=created_time,
                            signed_time=signed_time,
                            order_index=order_index,
                        )
                    )
                    if c_bytes is not None:
                        report.promises_signed_migrated += 1
                    else:
                        report.promises_pending_migrated += 1

                await writer.write_promises(out_promises)

            # 5. Stream & write spent proofs (SPENT always takes precedence over PENDING)
            seen_proof_ys: Set[bytes] = set()
            async for batch in reader.iter_proofs_used(options.batch_size):
                out_proofs: List[ProofRecord] = []
                for row in batch:
                    ks_id = str(row["id"]).strip()
                    if ks_id in skipped_keyset_ids:
                        report.proofs_skipped += 1
                        continue
                    if ks_id not in valid_keyset_ids:
                        if options.allow_orphans:
                            report.proofs_skipped += 1
                            continue
                        raise ValueError(
                            f"Orphan spent proof references unknown keyset '{ks_id}'. "
                            "Pass --allow-orphans to skip orphaned rows."
                        )

                    secret = str(row["secret"])
                    y_bytes = _resolve_proof_y(row.get("y"), secret)
                    if y_bytes in seen_proof_ys:
                        report.proofs_deduplicated += 1
                        continue
                    seen_proof_ys.add(y_bytes)

                    raw_c = row.get("c")
                    if raw_c is None or str(raw_c).strip() == "":
                        if options.allow_empty_c:
                            c_bytes = SECP256K1_GENERATOR_BYTES
                            report.empty_c_placeholders_used += 1
                        else:
                            raise ValueError(
                                f"Spent proof on keyset {ks_id} has empty C (nutshell#1199). "
                                "Pass --allow-empty-c to substitute secp256k1 generator G."
                            )
                    else:
                        c_bytes, _ = normalize_hex_pubkey(str(raw_c))

                    witness_raw = row.get("witness")
                    witness = (
                        str(witness_raw)
                        if witness_raw is not None and str(witness_raw).strip() != ""
                        else None
                    )
                    melt_q = row.get("melt_quote")
                    quote_id_str = (
                        str(melt_q).strip()
                        if melt_q is not None and str(melt_q).strip() != ""
                        else None
                    )
                    created_time = clamp_int4(
                        parse_timestamp(row.get("created"), default=0)
                    )

                    out_proofs.append(
                        ProofRecord(
                            y=y_bytes,
                            amount=int(row["amount"]),
                            keyset_id=ks_id,
                            secret=secret,
                            c=c_bytes,
                            witness=witness,
                            state="SPENT",
                            quote_id=quote_id_str,
                            created_time=created_time,
                        )
                    )
                await writer.write_proofs(out_proofs)
                report.proofs_spent_migrated += len(out_proofs)

            # 6. Stream & write pending proofs (deduplicating any already in SPENT)
            async for batch in reader.iter_proofs_pending(options.batch_size):
                out_pending: List[ProofRecord] = []
                for row in batch:
                    ks_id = str(row["id"]).strip()
                    if ks_id in skipped_keyset_ids:
                        report.proofs_skipped += 1
                        continue
                    if ks_id not in valid_keyset_ids:
                        if options.allow_orphans:
                            report.proofs_skipped += 1
                            continue
                        raise ValueError(
                            f"Orphan pending proof references unknown keyset '{ks_id}'. "
                            "Pass --allow-orphans to skip orphaned rows."
                        )

                    secret = str(row["secret"])
                    y_bytes = _resolve_proof_y(row.get("y"), secret)
                    if y_bytes in seen_proof_ys:
                        # Proof already recorded as SPENT -> SPENT wins.
                        report.proofs_deduplicated += 1
                        continue
                    seen_proof_ys.add(y_bytes)

                    raw_c = row.get("c")
                    if raw_c is None or str(raw_c).strip() == "":
                        raise ValueError(
                            f"Pending proof on keyset {ks_id} has empty C; "
                            "pending proofs must have a valid signature C."
                        )
                    c_bytes, _ = normalize_hex_pubkey(str(raw_c))

                    witness_raw = row.get("witness")
                    witness = (
                        str(witness_raw)
                        if witness_raw is not None and str(witness_raw).strip() != ""
                        else None
                    )
                    melt_q = row.get("melt_quote")
                    quote_id_str = (
                        str(melt_q).strip()
                        if melt_q is not None and str(melt_q).strip() != ""
                        else None
                    )
                    created_time = clamp_int4(
                        parse_timestamp(row.get("created"), default=0)
                    )

                    out_pending.append(
                        ProofRecord(
                            y=y_bytes,
                            amount=int(row["amount"]),
                            keyset_id=ks_id,
                            secret=secret,
                            c=c_bytes,
                            witness=witness,
                            state="PENDING",
                            quote_id=quote_id_str,
                            created_time=created_time,
                        )
                    )
                await writer.write_proofs(out_pending)
                report.proofs_pending_migrated += len(out_pending)

            # 7. Rebuild keyset_amounts & keyset_epoch aggregates
            await writer.rebuild_aggregates(len(valid_keysets))

            # 8. Seed kv_store mint_info.pubkey so stock CDK v0.18.x config init works
            if root_pubkey_hex is not None:
                await writer.write_mint_info_pubkey(root_pubkey_hex)
                report.mint_info_seeded = True
                report.mint_pubkey = root_pubkey_hex
            else:
                report.warnings.append(
                    "No --mnemonic, --seed, or --mint-pubkey supplied; kv_store mint_info was not seeded. "
                    "Supply one so stock `cdk-mintd v0.18.x config init --existing-mint` succeeds."
                )

            await writer.commit()
        except Exception:
            await writer.rollback()
            raise
        finally:
            await writer.close()
    finally:
        await reader.close()

    if options.verify_after:
        from .verifier import verify_migration

        report.verification = await verify_migration(
            source=options.source,
            target=options.target,
            source_engine=options.source_engine,
            target_engine=options.target_engine,
            allow_orphans=options.allow_orphans,
        )
        if not report.verification.passed:
            raise RuntimeError(
                "Post-migration verification failed:\n- "
                + "\n- ".join(report.verification.mismatches)
            )

    return report


def _resolve_proof_y(raw_y: Any, secret: str) -> bytes:
    """Resolve 33-byte compressed Y from stored column or hash_to_curve(secret)."""
    if raw_y is not None and str(raw_y).strip() != "":
        y_bytes, _ = normalize_hex_pubkey(str(raw_y))
        return y_bytes
    return hash_to_curve(secret.encode("utf-8"))
