"""Streaming O(N) readers for Nutshell SQLite and PostgreSQL databases."""

from __future__ import annotations

import datetime
import sqlite3
from abc import ABC, abstractmethod
from typing import Any, AsyncIterator, Dict, List, Optional, Set
from urllib.parse import urlparse

from .models import DbEngine

RawRow = Dict[str, Any]


def detect_engine(dsn_or_path: str, explicit: Optional[DbEngine] = None) -> DbEngine:
    """Infer database engine from a connection string or file path."""
    if explicit is not None:
        return explicit
    parsed = urlparse(dsn_or_path)
    if parsed.scheme in ("postgres", "postgresql"):
        return "postgres"
    return "sqlite"


def parse_timestamp(value: Any, default: int = 0) -> int:
    """Convert Nutshell integer/float/string/datetime timestamps to Unix seconds."""
    if value is None:
        return default
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return int(value.replace(tzinfo=datetime.timezone.utc).timestamp())
        return int(value.timestamp())
    if isinstance(value, (int, float)):
        return max(0, int(value))
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        try:
            return max(0, int(float(text)))
        except ValueError:
            pass
        normalized = text.replace("Z", "+00:00")
        try:
            dt = datetime.datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return max(0, int(dt.timestamp()))
        except ValueError:
            pass
        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
        ):
            try:
                dt = datetime.datetime.strptime(text, fmt).replace(
                    tzinfo=datetime.timezone.utc
                )
                return max(0, int(dt.timestamp()))
            except ValueError:
                continue
    return default


class NutshellReader(ABC):
    """Abstract streaming reader over a Nutshell mint database."""

    engine: DbEngine

    @abstractmethod
    async def open(self) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...

    @abstractmethod
    async def get_schema_version(self) -> int: ...

    @abstractmethod
    async def get_table_columns(self, table: str) -> Set[str]: ...

    @abstractmethod
    async def table_exists(self, table: str) -> bool: ...

    @abstractmethod
    async def fetch_keysets(self) -> List[RawRow]: ...

    @abstractmethod
    def iter_mint_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]: ...

    @abstractmethod
    def iter_melt_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]: ...

    @abstractmethod
    def iter_promises(self, batch_size: int) -> AsyncIterator[List[RawRow]]: ...

    @abstractmethod
    def iter_proofs_used(self, batch_size: int) -> AsyncIterator[List[RawRow]]: ...

    @abstractmethod
    def iter_proofs_pending(self, batch_size: int) -> AsyncIterator[List[RawRow]]: ...

    @abstractmethod
    async def fetch_scalar(self, sql: str) -> Any: ...

    @abstractmethod
    async def fetch_all(self, sql: str) -> List[RawRow]: ...


def _build_mint_quotes_sql(cols: Set[str]) -> str:
    opt = lambda c: c if c in cols else f"NULL AS {c}"  # noqa: E731
    return (
        "SELECT quote, method, request, checking_id, unit, amount, "
        f"created_time, paid_time, state, {opt('pubkey')}, "
        f"{opt('issued_time')}, {opt('last_checked')}, "
        f"{opt('amount_paid')}, {opt('amount_issued')}, {opt('updated_at')} "
        "FROM mint_quotes"
    )


def _build_melt_quotes_sql(cols: Set[str]) -> str:
    opt = lambda c: c if c in cols else f"NULL AS {c}"  # noqa: E731
    return (
        "SELECT quote, method, request, checking_id, unit, amount, fee_reserve, "
        f"created_time, paid_time, {opt('fee_paid')}, {opt('proof')}, "
        f"state, {opt('expiry')} "
        "FROM melt_quotes"
    )


def _build_promises_sql(cols: Set[str]) -> str:
    opt = lambda c: c if c in cols else f"NULL AS {c}"  # noqa: E731
    return (
        f"SELECT amount, id, b_, c_, {opt('dleq_e')}, {opt('dleq_s')}, "
        f"{opt('created')}, {opt('mint_quote')}, {opt('melt_quote')}, "
        f"{opt('order_index')} "
        "FROM promises"
    )


def _build_proofs_sql(table: str, cols: Set[str]) -> str:
    opt = lambda c: c if c in cols else f"NULL AS {c}"  # noqa: E731
    return (
        f"SELECT amount, c, secret, {opt('y')}, id, {opt('witness')}, "
        f"{opt('created')}, {opt('melt_quote')} "
        f"FROM {table}"
    )


def _build_keysets_sql(cols: Set[str]) -> str:
    opt = lambda c: c if c in cols else f"NULL AS {c}"  # noqa: E731
    return (
        "SELECT id, derivation_path, valid_from, valid_to, active, version, "
        f"unit, {opt('input_fee_ppk')}, {opt('amounts')}, {opt('final_expiry')} "
        "FROM keysets"
    )


class SqliteNutshellReader(NutshellReader):
    """Read-only SQLite Nutshell reader using O(N) cursor fetchmany streaming."""

    engine: DbEngine = "sqlite"

    def __init__(self, path: str) -> None:
        self._path = path
        self._conn: Optional[sqlite3.Connection] = None

    async def open(self) -> None:
        uri = f"file:{self._path}?mode=ro"
        self._conn = sqlite3.connect(uri, uri=True)
        self._conn.row_factory = sqlite3.Row

    async def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLite reader is not open")
        return self._conn

    async def get_schema_version(self) -> int:
        conn = self._require_conn()
        row = conn.execute(
            "SELECT MAX(version) AS v FROM dbversions WHERE db = 'mint'"
        ).fetchone()
        if row is None or row["v"] is None:
            raise RuntimeError("Could not read mint schema version from dbversions")
        return int(row["v"])

    async def get_table_columns(self, table: str) -> Set[str]:
        conn = self._require_conn()
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {str(r["name"]).lower() for r in rows}

    async def table_exists(self, table: str) -> bool:
        conn = self._require_conn()
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        return row is not None

    async def fetch_keysets(self) -> List[RawRow]:
        cols = await self.get_table_columns("keysets")
        sql = _build_keysets_sql(cols)
        return [dict(r) for r in self._require_conn().execute(sql).fetchall()]

    async def _iter_query(
        self, sql: str, batch_size: int
    ) -> AsyncIterator[List[RawRow]]:
        cur = self._require_conn().execute(sql)
        try:
            while True:
                rows = cur.fetchmany(batch_size)
                if not rows:
                    break
                yield [dict(r) for r in rows]
        finally:
            cur.close()

    async def iter_mint_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("mint_quotes")
        async for batch in self._iter_query(_build_mint_quotes_sql(cols), batch_size):
            yield batch

    async def iter_melt_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("melt_quotes")
        async for batch in self._iter_query(_build_melt_quotes_sql(cols), batch_size):
            yield batch

    async def iter_promises(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("promises")
        async for batch in self._iter_query(_build_promises_sql(cols), batch_size):
            yield batch

    async def iter_proofs_used(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("proofs_used")
        async for batch in self._iter_query(
            _build_proofs_sql("proofs_used", cols), batch_size
        ):
            yield batch

    async def iter_proofs_pending(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("proofs_pending")
        async for batch in self._iter_query(
            _build_proofs_sql("proofs_pending", cols), batch_size
        ):
            yield batch

    async def fetch_scalar(self, sql: str) -> Any:
        row = self._require_conn().execute(sql).fetchone()
        return row[0] if row is not None else None

    async def fetch_all(self, sql: str) -> List[RawRow]:
        return [dict(r) for r in self._require_conn().execute(sql).fetchall()]


class PostgresNutshellReader(NutshellReader):
    """Read-only PostgreSQL Nutshell reader using server-side asyncpg cursors (O(N))."""

    engine: DbEngine = "postgres"

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._conn: Any = None

    async def open(self) -> None:
        import asyncpg

        self._conn = await asyncpg.connect(self._dsn)

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    def _require_conn(self) -> Any:
        if self._conn is None:
            raise RuntimeError("PostgreSQL reader is not open")
        return self._conn

    async def get_schema_version(self) -> int:
        val = await self._require_conn().fetchval(
            "SELECT MAX(version) FROM dbversions WHERE db = 'mint'"
        )
        if val is None:
            raise RuntimeError("Could not read mint schema version from dbversions")
        return int(val)

    async def get_table_columns(self, table: str) -> Set[str]:
        rows = await self._require_conn().fetch(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = $1
            """,
            table,
        )
        return {str(r["column_name"]).lower() for r in rows}

    async def table_exists(self, table: str) -> bool:
        val = await self._require_conn().fetchval(
            """
            SELECT EXISTS (
                SELECT 1
                FROM information_schema.tables
                WHERE table_schema = current_schema() AND table_name = $1
            )
            """,
            table,
        )
        return bool(val)

    async def fetch_keysets(self) -> List[RawRow]:
        cols = await self.get_table_columns("keysets")
        rows = await self._require_conn().fetch(_build_keysets_sql(cols))
        return [dict(r) for r in rows]

    async def _iter_cursor(
        self, sql: str, batch_size: int
    ) -> AsyncIterator[List[RawRow]]:
        conn = self._require_conn()
        async with conn.transaction(readonly=True):
            cursor = await conn.cursor(sql)
            while True:
                rows = await cursor.fetch(batch_size)
                if not rows:
                    break
                yield [dict(r) for r in rows]

    async def iter_mint_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("mint_quotes")
        async for batch in self._iter_cursor(_build_mint_quotes_sql(cols), batch_size):
            yield batch

    async def iter_melt_quotes(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("melt_quotes")
        async for batch in self._iter_cursor(_build_melt_quotes_sql(cols), batch_size):
            yield batch

    async def iter_promises(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("promises")
        async for batch in self._iter_cursor(_build_promises_sql(cols), batch_size):
            yield batch

    async def iter_proofs_used(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("proofs_used")
        async for batch in self._iter_cursor(
            _build_proofs_sql("proofs_used", cols), batch_size
        ):
            yield batch

    async def iter_proofs_pending(self, batch_size: int) -> AsyncIterator[List[RawRow]]:
        cols = await self.get_table_columns("proofs_pending")
        async for batch in self._iter_cursor(
            _build_proofs_sql("proofs_pending", cols), batch_size
        ):
            yield batch

    async def fetch_scalar(self, sql: str) -> Any:
        return await self._require_conn().fetchval(sql)

    async def fetch_all(self, sql: str) -> List[RawRow]:
        rows = await self._require_conn().fetch(sql)
        return [dict(r) for r in rows]


def create_reader(source: str, engine: Optional[DbEngine] = None) -> NutshellReader:
    """Create the appropriate Nutshell reader for SQLite or PostgreSQL."""
    resolved = detect_engine(source, engine)
    if resolved == "postgres":
        return PostgresNutshellReader(source)
    return SqliteNutshellReader(source)
