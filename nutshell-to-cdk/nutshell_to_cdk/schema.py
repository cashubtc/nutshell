"""Bundled CDK v0.18.0 SQL migration loader and runner for SQLite and PostgreSQL."""

from __future__ import annotations

import pathlib
import sqlite3
from typing import Any, List, Tuple

from .models import DbEngine

MIGRATIONS_ROOT = pathlib.Path(__file__).resolve().parent / "migrations"


def _migration_sort_key(path: pathlib.Path) -> Tuple[int, str]:
    """Match CDK `crates/cdk-sql-common/build.rs` numeric-prefix sort order."""
    name = path.name
    prefix = name.split("_", 1)[0]
    if prefix.isdigit():
        num = int(prefix)
        if num != 0:
            return (num, name)
    return (0, name)


def list_cdk_migrations(engine: DbEngine) -> List[Tuple[str, str]]:
    """Return ordered list of `(filename, sql)` for the pinned CDK v0.18.0 schema."""
    directory = MIGRATIONS_ROOT / engine
    if not directory.is_dir():
        raise FileNotFoundError(
            f"Bundled CDK {engine} migrations not found at {directory}"
        )
    files = [p for p in directory.iterdir() if p.is_file() and p.suffix == ".sql"]
    files.sort(key=_migration_sort_key)
    if not files:
        raise RuntimeError(f"No SQL migration files found in {directory}")
    return [(p.name, p.read_text(encoding="utf-8")) for p in files]


def init_cdk_sqlite_schema(conn: sqlite3.Connection) -> List[str]:
    """Apply all pinned CDK v0.18.0 SQLite migrations and record them in `migrations`."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS migrations (
            name TEXT PRIMARY KEY,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    applied: List[str] = []
    for name, sql in list_cdk_migrations("sqlite"):
        row = conn.execute(
            "SELECT name FROM migrations WHERE name = ?", (name,)
        ).fetchone()
        if row is not None:
            continue
        conn.executescript(sql)
        conn.execute("INSERT INTO migrations (name) VALUES (?)", (name,))
        applied.append(name)
    conn.commit()
    return applied


async def init_cdk_postgres_schema(conn: Any) -> List[str]:
    """Apply all pinned CDK v0.18.0 PostgreSQL migrations via an asyncpg connection."""
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS migrations (
            name TEXT PRIMARY KEY,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    applied: List[str] = []
    for name, sql in list_cdk_migrations("postgres"):
        existing = await conn.fetchval(
            "SELECT name FROM migrations WHERE name = $1", name
        )
        if existing is not None:
            continue
        await conn.execute(sql)
        await conn.execute("INSERT INTO migrations (name) VALUES ($1)", name)
        applied.append(name)
    return applied
