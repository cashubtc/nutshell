"""Batched atomic writers targeting the pinned CDK v0.18.0 SQLite and PostgreSQL schemas."""

from __future__ import annotations

import json
import pathlib
import sqlite3
import time
from abc import ABC, abstractmethod
from typing import Any, List, Optional, Tuple

from .models import (
    DbEngine,
    KeysetRecord,
    MeltQuoteRecord,
    MintQuoteRecord,
    PromiseRecord,
    ProofRecord,
)
from .readers import detect_engine
from .schema import init_cdk_postgres_schema, init_cdk_sqlite_schema

CDK_MINT_PRIMARY_NAMESPACE = "cdk_mint"
CDK_MINT_CONFIG_SECONDARY_NAMESPACE = "config"
CDK_MINT_CONFIG_KV_KEY = "mint_info"

_POPULATED_CHECK_TABLES = (
    "keyset",
    "mint_quote",
    "melt_quote",
    "blind_signature",
    "proof",
)


class CdkWriter(ABC):
    """Abstract batched writer for a fresh CDK v0.18.0 mint database."""

    engine: DbEngine

    @abstractmethod
    async def open_and_initialize(self) -> None: ...

    @abstractmethod
    async def commit(self) -> None: ...

    @abstractmethod
    async def rollback(self) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...

    @abstractmethod
    async def write_keysets(self, keysets: List[KeysetRecord]) -> None: ...

    @abstractmethod
    async def write_mint_quotes(
        self, quotes: List[MintQuoteRecord]
    ) -> Tuple[int, int]: ...

    @abstractmethod
    async def write_melt_quotes(self, quotes: List[MeltQuoteRecord]) -> None: ...

    @abstractmethod
    async def write_promises(self, promises: List[PromiseRecord]) -> None: ...

    @abstractmethod
    async def write_proofs(self, proofs: List[ProofRecord]) -> None: ...

    @abstractmethod
    async def rebuild_aggregates(self, keyset_count: int) -> None: ...

    @abstractmethod
    async def write_mint_info_pubkey(self, root_pubkey_hex: str) -> None: ...


class SqliteCdkWriter(CdkWriter):
    """Atomic batched writer for CDK v0.18.0 SQLite databases."""

    engine: DbEngine = "sqlite"

    def __init__(self, target_path: str) -> None:
        self._path = pathlib.Path(target_path)
        self._conn: Optional[sqlite3.Connection] = None
        self._created_file = False

    async def open_and_initialize(self) -> None:
        if self._path.exists() and self._path.stat().st_size > 0:
            raise FileExistsError(
                f"Target SQLite database already exists and is non-empty: {self._path}. "
                "Specify a fresh target path."
            )
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._created_file = not self._path.exists()
        conn = sqlite3.connect(str(self._path))
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA foreign_keys = OFF;")
        init_cdk_sqlite_schema(conn)
        conn.execute("PRAGMA foreign_keys = ON;")
        # Begin explicit single transaction for all data writes
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE;")
        self._conn = conn

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLite CDK writer is not open")
        return self._conn

    async def commit(self) -> None:
        conn = self._require_conn()
        if conn.in_transaction:
            conn.execute("COMMIT;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    async def rollback(self) -> None:
        if self._conn is not None and self._conn.in_transaction:
            self._conn.execute("ROLLBACK;")

    async def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    async def write_keysets(self, keysets: List[KeysetRecord]) -> None:
        if not keysets:
            return
        conn = self._require_conn()
        conn.executemany(
            """
            INSERT INTO keyset (
                id, unit, active, valid_from, valid_to, derivation_path,
                input_fee_ppk, derivation_path_index, amounts, issuer_version
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    ks.id,
                    ks.unit,
                    1 if ks.active else 0,
                    ks.valid_from,
                    ks.valid_to,
                    ks.derivation_path,
                    ks.input_fee_ppk,
                    ks.derivation_path_index,
                    json.dumps(ks.amounts, separators=(",", ":")),
                    ks.issuer_version,
                )
                for ks in keysets
            ],
        )

    async def write_mint_quotes(self, quotes: List[MintQuoteRecord]) -> Tuple[int, int]:
        if not quotes:
            return (0, 0)
        conn = self._require_conn()
        conn.executemany(
            """
            INSERT INTO mint_quote (
                id, amount, unit, request, expiry, request_lookup_id, pubkey,
                created_time, amount_paid, amount_issued, updated_at, last_checked,
                payment_method, request_lookup_id_kind, extra_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            [
                (
                    q.id,
                    q.amount,
                    q.unit,
                    q.request,
                    q.expiry,
                    q.request_lookup_id,
                    q.pubkey,
                    q.created_time,
                    q.amount_paid,
                    q.amount_issued,
                    q.updated_at,
                    q.last_checked,
                    q.payment_method,
                    q.request_lookup_id_kind,
                )
                for q in quotes
            ],
        )

        payment_rows = [
            (
                q.id,
                f"migrated-{q.id}",
                q.paid_time if q.paid_time is not None else q.created_time,
                q.amount_paid,
            )
            for q in quotes
            if q.amount_paid > 0
        ]
        if payment_rows:
            conn.executemany(
                """
                INSERT INTO mint_quote_payments (quote_id, payment_id, timestamp, amount)
                VALUES (?, ?, ?, ?)
                """,
                payment_rows,
            )

        issued_rows = [
            (
                q.id,
                q.amount_issued,
                q.issued_time
                if q.issued_time is not None
                else (q.paid_time if q.paid_time is not None else q.created_time),
            )
            for q in quotes
            if q.amount_issued > 0
        ]
        if issued_rows:
            conn.executemany(
                """
                INSERT INTO mint_quote_issued (quote_id, amount, timestamp)
                VALUES (?, ?, ?)
                """,
                issued_rows,
            )

        return (len(payment_rows), len(issued_rows))

    async def write_melt_quotes(self, quotes: List[MeltQuoteRecord]) -> None:
        if not quotes:
            return
        conn = self._require_conn()
        conn.executemany(
            """
            INSERT INTO melt_quote (
                id, unit, amount, request, fee_reserve, state, expiry,
                payment_proof, estimated_blocks, fee_options, selected_fee_index,
                request_lookup_id, created_time, paid_time, options,
                request_lookup_id_kind, payment_method, extra_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '[]', NULL, ?, ?, ?, NULL, ?, ?, NULL)
            """,
            [
                (
                    q.id,
                    q.unit,
                    q.amount,
                    q.request_json,
                    q.fee_reserve,
                    q.state,
                    q.expiry,
                    q.payment_proof,
                    q.request_lookup_id,
                    q.created_time,
                    q.paid_time,
                    q.request_lookup_id_kind,
                    q.payment_method,
                )
                for q in quotes
            ],
        )

    async def write_promises(self, promises: List[PromiseRecord]) -> None:
        if not promises:
            return
        conn = self._require_conn()
        conn.executemany(
            """
            INSERT INTO blind_signature (
                blinded_message, amount, keyset_id, c, dleq_e, dleq_s,
                quote_id, created_time, signed_time, operation_kind,
                operation_id, order_index
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
            """,
            [
                (
                    p.blinded_message,
                    p.amount,
                    p.keyset_id,
                    p.c,
                    p.dleq_e,
                    p.dleq_s,
                    p.quote_id,
                    p.created_time,
                    p.signed_time,
                    p.order_index,
                )
                for p in promises
            ],
        )

    async def write_proofs(self, proofs: List[ProofRecord]) -> None:
        if not proofs:
            return
        conn = self._require_conn()
        conn.executemany(
            """
            INSERT INTO proof (
                y, amount, keyset_id, secret, c, witness, state,
                quote_id, created_time, operation_kind, operation_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
            """,
            [
                (
                    p.y,
                    p.amount,
                    p.keyset_id,
                    p.secret,
                    p.c,
                    p.witness,
                    p.state,
                    p.quote_id,
                    p.created_time,
                )
                for p in proofs
            ],
        )

    async def rebuild_aggregates(self, keyset_count: int) -> None:
        conn = self._require_conn()
        conn.execute("DELETE FROM keyset_amounts;")
        conn.execute(
            """
            INSERT INTO keyset_amounts (keyset_id, total_issued, total_redeemed, fee_collected)
            SELECT
                k.id,
                COALESCE(bs.total_issued, 0),
                COALESCE(p.total_redeemed, 0),
                0
            FROM keyset k
            LEFT JOIN (
                SELECT keyset_id, SUM(amount) AS total_issued
                FROM blind_signature
                WHERE c IS NOT NULL
                GROUP BY keyset_id
            ) bs ON k.id = bs.keyset_id
            LEFT JOIN (
                SELECT keyset_id, SUM(amount) AS total_redeemed
                FROM proof
                WHERE state = 'SPENT'
                GROUP BY keyset_id
            ) p ON k.id = p.keyset_id
            WHERE COALESCE(bs.total_issued, 0) > 0 OR COALESCE(p.total_redeemed, 0) > 0
            """
        )
        conn.execute(
            """
            INSERT INTO keyset_epoch (id, epoch)
            VALUES (0, ?)
            ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch
            """,
            (keyset_count,),
        )

    async def write_mint_info_pubkey(self, root_pubkey_hex: str) -> None:
        conn = self._require_conn()
        now = int(time.time())
        payload = json.dumps(
            {"pubkey": root_pubkey_hex, "nuts": {}}, separators=(",", ":")
        ).encode("utf-8")
        conn.execute(
            """
            INSERT INTO kv_store (
                primary_namespace, secondary_namespace, key, value, created_time, updated_time
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(primary_namespace, secondary_namespace, key)
            DO UPDATE SET value = excluded.value, updated_time = excluded.updated_time
            """,
            (
                CDK_MINT_PRIMARY_NAMESPACE,
                CDK_MINT_CONFIG_SECONDARY_NAMESPACE,
                CDK_MINT_CONFIG_KV_KEY,
                payload,
                now,
                now,
            ),
        )


class PostgresCdkWriter(CdkWriter):
    """Atomic batched writer for CDK v0.18.0 PostgreSQL databases using asyncpg."""

    engine: DbEngine = "postgres"

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._conn: Any = None
        self._tx: Any = None

    async def open_and_initialize(self) -> None:
        import asyncpg

        conn = await asyncpg.connect(self._dsn)
        self._conn = conn
        # Abort if target already has CDK data
        for table in _POPULATED_CHECK_TABLES:
            exists = await conn.fetchval(
                """
                SELECT EXISTS (
                    SELECT 1 FROM information_schema.tables
                    WHERE table_schema = current_schema() AND table_name = $1
                )
                """,
                table,
            )
            if exists:
                count = await conn.fetchval(f"SELECT COUNT(*) FROM {table}")
                if count and int(count) > 0:
                    await conn.close()
                    self._conn = None
                    raise RuntimeError(
                        f"Target PostgreSQL database is not empty: table '{table}' already has {count} rows."
                    )

        tx = conn.transaction()
        await tx.start()
        self._tx = tx
        await init_cdk_postgres_schema(conn)

    def _require_conn(self) -> Any:
        if self._conn is None:
            raise RuntimeError("PostgreSQL CDK writer is not open")
        return self._conn

    async def commit(self) -> None:
        if self._tx is not None:
            await self._tx.commit()
            self._tx = None

    async def rollback(self) -> None:
        if self._tx is not None:
            await self._tx.rollback()
            self._tx = None

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def write_keysets(self, keysets: List[KeysetRecord]) -> None:
        if not keysets:
            return
        conn = self._require_conn()
        await conn.executemany(
            """
            INSERT INTO keyset (
                id, unit, active, valid_from, valid_to, derivation_path,
                input_fee_ppk, derivation_path_index, amounts, issuer_version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """,
            [
                (
                    ks.id,
                    ks.unit,
                    ks.active,
                    ks.valid_from,
                    ks.valid_to,
                    ks.derivation_path,
                    ks.input_fee_ppk,
                    ks.derivation_path_index,
                    json.dumps(ks.amounts, separators=(",", ":")),
                    ks.issuer_version,
                )
                for ks in keysets
            ],
        )

    async def write_mint_quotes(self, quotes: List[MintQuoteRecord]) -> Tuple[int, int]:
        if not quotes:
            return (0, 0)
        conn = self._require_conn()
        await conn.copy_records_to_table(
            "mint_quote",
            columns=[
                "id",
                "amount",
                "unit",
                "request",
                "expiry",
                "request_lookup_id",
                "pubkey",
                "created_time",
                "amount_paid",
                "amount_issued",
                "updated_at",
                "last_checked",
                "payment_method",
                "request_lookup_id_kind",
                "extra_json",
            ],
            records=[
                (
                    q.id,
                    q.amount,
                    q.unit,
                    q.request,
                    q.expiry,
                    q.request_lookup_id,
                    q.pubkey,
                    q.created_time,
                    q.amount_paid,
                    q.amount_issued,
                    q.updated_at,
                    q.last_checked,
                    q.payment_method,
                    q.request_lookup_id_kind,
                    None,
                )
                for q in quotes
            ],
        )

        payment_rows = [
            (
                q.id,
                f"migrated-{q.id}",
                q.paid_time if q.paid_time is not None else q.created_time,
                q.amount_paid,
            )
            for q in quotes
            if q.amount_paid > 0
        ]
        if payment_rows:
            await conn.copy_records_to_table(
                "mint_quote_payments",
                columns=["quote_id", "payment_id", "timestamp", "amount"],
                records=payment_rows,
            )

        issued_rows = [
            (
                q.id,
                q.amount_issued,
                q.issued_time
                if q.issued_time is not None
                else (q.paid_time if q.paid_time is not None else q.created_time),
            )
            for q in quotes
            if q.amount_issued > 0
        ]
        if issued_rows:
            await conn.copy_records_to_table(
                "mint_quote_issued",
                columns=["quote_id", "amount", "timestamp"],
                records=issued_rows,
            )

        return (len(payment_rows), len(issued_rows))

    async def write_melt_quotes(self, quotes: List[MeltQuoteRecord]) -> None:
        if not quotes:
            return
        conn = self._require_conn()
        await conn.copy_records_to_table(
            "melt_quote",
            columns=[
                "id",
                "unit",
                "amount",
                "request",
                "fee_reserve",
                "state",
                "expiry",
                "payment_proof",
                "estimated_blocks",
                "fee_options",
                "selected_fee_index",
                "request_lookup_id",
                "created_time",
                "paid_time",
                "options",
                "request_lookup_id_kind",
                "payment_method",
                "extra_json",
            ],
            records=[
                (
                    q.id,
                    q.unit,
                    q.amount,
                    q.request_json,
                    q.fee_reserve,
                    q.state,
                    q.expiry,
                    q.payment_proof,
                    None,
                    "[]",
                    None,
                    q.request_lookup_id,
                    q.created_time,
                    q.paid_time,
                    None,
                    q.request_lookup_id_kind,
                    q.payment_method,
                    None,
                )
                for q in quotes
            ],
        )

    async def write_promises(self, promises: List[PromiseRecord]) -> None:
        if not promises:
            return
        conn = self._require_conn()
        await conn.copy_records_to_table(
            "blind_signature",
            columns=[
                "blinded_message",
                "amount",
                "keyset_id",
                "c",
                "dleq_e",
                "dleq_s",
                "quote_id",
                "created_time",
                "signed_time",
                "operation_kind",
                "operation_id",
                "order_index",
            ],
            records=[
                (
                    p.blinded_message,
                    p.amount,
                    p.keyset_id,
                    p.c,
                    p.dleq_e,
                    p.dleq_s,
                    p.quote_id,
                    p.created_time,
                    p.signed_time,
                    None,
                    None,
                    p.order_index,
                )
                for p in promises
            ],
        )

    async def write_proofs(self, proofs: List[ProofRecord]) -> None:
        if not proofs:
            return
        conn = self._require_conn()
        await conn.copy_records_to_table(
            "proof",
            columns=[
                "y",
                "amount",
                "keyset_id",
                "secret",
                "c",
                "witness",
                "state",
                "quote_id",
                "created_time",
                "operation_kind",
                "operation_id",
            ],
            records=[
                (
                    p.y,
                    p.amount,
                    p.keyset_id,
                    p.secret,
                    p.c,
                    p.witness,
                    p.state,
                    p.quote_id,
                    p.created_time,
                    None,
                    None,
                )
                for p in proofs
            ],
        )

    async def rebuild_aggregates(self, keyset_count: int) -> None:
        conn = self._require_conn()
        await conn.execute("DELETE FROM keyset_amounts;")
        await conn.execute(
            """
            INSERT INTO keyset_amounts (keyset_id, total_issued, total_redeemed, fee_collected)
            SELECT
                k.id,
                COALESCE(bs.total_issued, 0),
                COALESCE(p.total_redeemed, 0),
                0
            FROM keyset k
            LEFT JOIN (
                SELECT keyset_id, SUM(amount) AS total_issued
                FROM blind_signature
                WHERE c IS NOT NULL
                GROUP BY keyset_id
            ) bs ON k.id = bs.keyset_id
            LEFT JOIN (
                SELECT keyset_id, SUM(amount) AS total_redeemed
                FROM proof
                WHERE state = 'SPENT'
                GROUP BY keyset_id
            ) p ON k.id = p.keyset_id
            WHERE COALESCE(bs.total_issued, 0) > 0 OR COALESCE(p.total_redeemed, 0) > 0
            """
        )
        await conn.execute(
            """
            INSERT INTO keyset_epoch (id, epoch)
            VALUES (0, $1)
            ON CONFLICT (id) DO UPDATE SET epoch = EXCLUDED.epoch
            """,
            keyset_count,
        )

    async def write_mint_info_pubkey(self, root_pubkey_hex: str) -> None:
        conn = self._require_conn()
        now = int(time.time())
        payload = json.dumps(
            {"pubkey": root_pubkey_hex, "nuts": {}}, separators=(",", ":")
        ).encode("utf-8")
        await conn.execute(
            """
            INSERT INTO kv_store (
                primary_namespace, secondary_namespace, key, value, created_time, updated_time
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (primary_namespace, secondary_namespace, key)
            DO UPDATE SET value = EXCLUDED.value, updated_time = EXCLUDED.updated_time
            """,
            CDK_MINT_PRIMARY_NAMESPACE,
            CDK_MINT_CONFIG_SECONDARY_NAMESPACE,
            CDK_MINT_CONFIG_KV_KEY,
            payload,
            now,
            now,
        )


def create_writer(target: str, engine: Optional[DbEngine] = None) -> CdkWriter:
    """Create the appropriate CDK v0.18.0 writer for SQLite or PostgreSQL."""
    resolved = detect_engine(target, engine)
    if resolved == "postgres":
        return PostgresCdkWriter(target)
    return SqliteCdkWriter(target)
