"""Data models, type aliases, and configuration for Nutshell-to-CDK migration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Tuple

DbEngine = Literal["sqlite", "postgres"]
ProofState = Literal["SPENT", "PENDING"]
MintQuoteState = Literal["UNPAID", "PAID", "ISSUED"]
MeltQuoteState = Literal["UNPAID", "PENDING", "PAID"]
KeysetTotals = Dict[str, Tuple[int, int]]

CDK_TARGET_VERSION = "0.18.0"
MIN_NUTSHELL_SCHEMA_VERSION = 38
MAX_NUTSHELL_SCHEMA_VERSION = 47
MAX_NUTSHELL_VERSION = (1, 0, 999999)
MIN_NUTSHELL_VERSION = (0, 15, 0)
INT4_MAX = 2_147_483_647
DEFAULT_BATCH_SIZE = 2000


@dataclass(frozen=True)
class MigrationOptions:
    """Controls how the migration handles historical Nutshell data quirks."""

    source: str
    target: str
    source_engine: Optional[DbEngine] = None
    target_engine: Optional[DbEngine] = None
    mnemonic: Optional[str] = None
    seed: Optional[str] = None
    mint_pubkey: Optional[str] = None
    allow_empty_c: bool = False
    allow_orphans: bool = False
    allow_unknown_schema: bool = False
    deduplicate_quotes: bool = False
    verify_seed: bool = True
    verify_after: bool = True
    batch_size: int = DEFAULT_BATCH_SIZE


@dataclass(frozen=True)
class KeysetRecord:
    """Normalized keyset ready for CDK `keyset` table insertion."""

    id: str
    unit: str
    active: bool
    valid_from: int
    valid_to: Optional[int]
    derivation_path: str
    derivation_path_index: int
    amounts: List[int]
    input_fee_ppk: int
    issuer_version: Optional[str]


@dataclass(frozen=True)
class MintQuoteRecord:
    """Normalized mint quote ready for CDK `mint_quote` + subtables."""

    id: str
    amount: Optional[int]
    unit: str
    request: str
    expiry: int
    request_lookup_id: str
    request_lookup_id_kind: str
    pubkey: Optional[str]
    created_time: int
    paid_time: Optional[int]
    issued_time: Optional[int]
    updated_at: int
    last_checked: int
    amount_paid: int
    amount_issued: int
    payment_method: str
    state: MintQuoteState


@dataclass(frozen=True)
class MeltQuoteRecord:
    """Normalized melt quote ready for CDK `melt_quote` table."""

    id: str
    unit: str
    amount: int
    request_json: str
    fee_reserve: int
    expiry: int
    state: MeltQuoteState
    payment_proof: Optional[str]
    request_lookup_id: str
    request_lookup_id_kind: str
    created_time: int
    paid_time: Optional[int]
    payment_method: str


@dataclass(frozen=True)
class PromiseRecord:
    """Normalized promise or pending blinded message for CDK `blind_signature`."""

    blinded_message: bytes
    amount: int
    keyset_id: str
    c: Optional[bytes]
    dleq_e: Optional[str]
    dleq_s: Optional[str]
    quote_id: Optional[str]
    created_time: int
    signed_time: Optional[int]
    order_index: int


@dataclass(frozen=True)
class ProofRecord:
    """Normalized spent or pending proof for CDK `proof` table."""

    y: bytes
    amount: int
    keyset_id: str
    secret: str
    c: bytes
    witness: Optional[str]
    state: ProofState
    quote_id: Optional[str]
    created_time: int


@dataclass
class PreflightReport:
    """Read-only diagnostic summary of a Nutshell source database."""

    engine: DbEngine
    schema_version: int
    total_keysets: int = 0
    supported_keysets: int = 0
    unsupported_keysets: List[str] = field(default_factory=list)
    keyset_versions: List[str] = field(default_factory=list)
    empty_amounts_keysets: List[str] = field(default_factory=list)
    mint_quotes: int = 0
    melt_quotes: int = 0
    promises_signed: int = 0
    promises_pending: int = 0
    proofs_spent: int = 0
    proofs_pending: int = 0
    spent_proofs_empty_c: int = 0
    pending_proofs_empty_c: int = 0
    proofs_in_both_tables: int = 0
    orphan_promises: int = 0
    orphan_proofs: int = 0
    uncompressed_or_spaced_b: int = 0
    null_mint_quote_states: int = 0
    null_melt_quote_states: int = 0
    placeholder_mint_lookup_ids: int = 0
    placeholder_melt_lookup_ids: int = 0
    duplicate_mint_lookup_ids: int = 0
    duplicate_mint_requests: int = 0
    duplicate_active_melt_lookup_ids: List[str] = field(default_factory=list)
    y2038_melt_expiries: int = 0
    warnings: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.blockers) == 0


@dataclass
class MigrationReport:
    """Summary of a completed Nutshell-to-CDK migration."""

    source_engine: DbEngine
    target_engine: DbEngine
    source_schema_version: int
    cdk_target_version: str = CDK_TARGET_VERSION
    keysets_migrated: int = 0
    keysets_skipped: List[str] = field(default_factory=list)
    mint_quotes_migrated: int = 0
    mint_quote_payments_inserted: int = 0
    mint_quote_issued_inserted: int = 0
    melt_quotes_migrated: int = 0
    promises_signed_migrated: int = 0
    promises_pending_migrated: int = 0
    promises_skipped: int = 0
    proofs_spent_migrated: int = 0
    proofs_pending_migrated: int = 0
    proofs_skipped: int = 0
    proofs_deduplicated: int = 0
    empty_c_placeholders_used: int = 0
    uncompressed_b_normalized: int = 0
    mint_info_seeded: bool = False
    mint_pubkey: Optional[str] = None
    seed_verified: bool = False
    warnings: List[str] = field(default_factory=list)
    verification: Optional[VerificationReport] = None


@dataclass
class VerificationReport:
    """Independent post-migration verification report."""

    passed: bool
    checks: Dict[str, bool] = field(default_factory=dict)
    mismatches: List[str] = field(default_factory=list)
    keyset_totals_source: KeysetTotals = field(default_factory=dict)
    keyset_totals_target: KeysetTotals = field(default_factory=dict)
