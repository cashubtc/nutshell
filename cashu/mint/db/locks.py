import hashlib
from dataclasses import dataclass, field
from typing import Optional, Sequence

from ...core.db import POSTGRES, Database, LockOptions


@dataclass(frozen=True)
class ProofLockOptions(LockOptions):
    """Coordinate proof transitions using stable, ordered nullifier lock keys."""

    table: str = field(default="proofs_pending", init=False)
    timeout: Optional[float] = 1
    Ys: Sequence[str] = field(kw_only=True)

    def resolve(self, db: Database) -> Sequence[LockOptions]:
        if not self.Ys:
            return []
        if db.type != POSTGRES:
            return [LockOptions(table=self.table, timeout=self.timeout)]

        namespace = f"cashu:proofs:v1:{db.table_with_schema(self.table)}\0".encode()
        keys = {
            int.from_bytes(
                hashlib.sha256(namespace + bytes.fromhex(Y)).digest()[:8],
                "big",
                signed=True,
            )
            for Y in self.Ys
        }
        return [
            LockOptions(table=self.table, advisory_key=key, timeout=self.timeout)
            for key in sorted(keys)
        ]


def mint_quotes_lock(quote_ids: Sequence[str]) -> LockOptions:
    """Build a deterministically ordered row lock for the given mint quotes."""
    unique_ids = sorted(set(quote_ids))
    if not unique_ids:
        raise ValueError("quote_ids must not be empty.")
    if len(unique_ids) == 1:
        return LockOptions(
            table="mint_quotes",
            select_statement="quote = :quote",
            parameters={"quote": unique_ids[0]},
        )
    parameters = {f"quote_{i}": quote_id for i, quote_id in enumerate(unique_ids)}
    placeholders = ", ".join(f":{key}" for key in parameters)
    return LockOptions(
        table="mint_quotes",
        select_statement=f"quote IN ({placeholders}) ORDER BY quote",
        parameters=parameters,
    )
