import json
import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

from loguru import logger

from ..core.base import (
    Amount,
    BlindedMessage,
    BlindedSignature,
    MeltQuote,
    MintBalanceLogEntry,
    MintKeyset,
    MintQuote,
    Proof,
    Unit,
)
from ..core.db import (
    POSTGRES,
    Connection,
    Database,
    LockOptions,
)
from ..core.errors import TransactionError


def _hex_prefix_ranges(hex_lower: str, max_alpha: int = 3) -> List[Tuple[str, str]]:
    """Build case-insensitive B-tree index prefix bounds covering all mixed-case variants of hex_lower."""
    prefixes = [""]
    alphas = 0
    pos = 0
    for ch in hex_lower:
        if "a" <= ch <= "f":
            if alphas == max_alpha:
                break
            prefixes = [p + ch for p in prefixes] + [p + ch.upper() for p in prefixes]
            alphas += 1
        else:
            prefixes = [p + ch for p in prefixes]
        pos += 1
    rem = len(hex_lower) - pos
    if rem == 0:
        return [(p, p) for p in prefixes]
    return [(p + ("0" * rem), p + ("g" * rem)) for p in prefixes]


def _proof_from_row(row: Any) -> Proof:
    return Proof(**{**dict(row), "C": row["c"]})


class LedgerCrud(ABC):
    """
    Database interface for Cashu mint.

    This class needs to be overloaded by any app that imports the Cashu mint and wants
    to use their own database.
    """

    @abstractmethod
    async def get_keyset(
        self,
        *,
        db: Database,
        id: str = "",
        unit: str = "",
        derivation_path: str = "",
        seed: str = "",
        conn: Optional[Connection] = None,
    ) -> List[MintKeyset]: ...

    @abstractmethod
    async def get_proofs_used(
        self,
        *,
        Ys: List[str],
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]: ...

    @abstractmethod
    async def invalidate_proof(
        self,
        *,
        db: Database,
        proof: Proof,
        quote_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def get_all_melt_quotes_from_pending_proofs(
        self,
        *,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]: ...

    @abstractmethod
    async def get_pending_proofs_for_quote(
        self,
        *,
        quote_id: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]: ...

    @abstractmethod
    async def get_proofs_pending(
        self,
        *,
        Ys: List[str],
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]: ...

    @abstractmethod
    async def set_proof_pending(
        self,
        *,
        db: Database,
        proof: Proof,
        quote_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def unset_proof_pending(
        self,
        *,
        proof: Proof,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def store_keyset(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def update_keyset(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def bump_keyset_balance(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def try_debit_keyset_balance(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> bool: ...

    @abstractmethod
    async def bump_keyset_fees_paid(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> None: ...

    async def flush_keyset_accounting(
        self, *, db: Database, batch_size: int = 1000
    ) -> int:
        """Aggregate queued accounting; synchronous CRUD implementations need no work."""
        return 0

    async def bump_keyset_balance_for_attempt(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        event_id: str,
        conn: Optional[Connection] = None,
    ) -> bool:
        """Record a balance delta; return True only when event_id is persisted as an attempt witness."""
        await self.bump_keyset_balance(db=db, keyset=keyset, amount=amount, conn=conn)
        return False

    async def has_keyset_accounting_event(
        self,
        *,
        db: Database,
        event_id: str,
        conn: Optional[Connection] = None,
    ) -> bool:
        """Return True when the persisted accounting journal contains event_id."""
        return False

    @abstractmethod
    async def get_balance(
        self,
        keyset: MintKeyset,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Tuple[Amount, Amount]: ...

    @abstractmethod
    async def store_blinded_message(
        self,
        *,
        db: Database,
        amount: int,
        b_: str,
        id: str,
        mint_id: Optional[str] = None,
        melt_id: Optional[str] = None,
        swap_id: Optional[str] = None,
        order_index: int = 0,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def delete_blinded_messages_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def update_blinded_message_signature(
        self,
        *,
        db: Database,
        amount: int,
        b_: str,
        c_: str,
        conn: Optional[Connection] = None,
    ) -> None: ...

    async def update_melt_blinded_message_signature(
        self,
        *,
        db: Database,
        melt_id: str,
        amount: int,
        raw_b: str,
        normalized_b: str,
        c_: str,
        order_index: int = 0,
        conn: Optional[Connection] = None,
    ) -> None:
        """Sign the promise row owned by melt_id, preserving custom CRUD compatibility."""
        await self.update_blinded_message_signature(
            db=db, amount=amount, b_=raw_b, c_=c_, conn=conn
        )

    async def get_mint_quote_outputs(
        self,
        *,
        db: Database,
        mint_id: str,
        b_s: List[str],
        conn: Optional[Connection] = None,
    ) -> Optional[List[Tuple[int, BlindedMessage]]]:
        """Return (order_index, output) rows owned by mint_id for indexed b_s keys, or None if unsupported."""
        return None

    @abstractmethod
    async def get_blinded_messages_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        signed: bool = False,
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]: ...

    @abstractmethod
    async def get_blind_signatures_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        conn: Optional[Connection] = None,
    ) -> List[BlindedSignature]: ...

    @abstractmethod
    async def get_blind_signature(
        self,
        *,
        db: Database,
        b_: str,
        conn: Optional[Connection] = None,
    ) -> Optional[BlindedSignature]: ...

    async def get_blind_signature_for_point(
        self,
        *,
        db: Database,
        candidate_bs: List[str],
        lower_bs: List[str],
        conn: Optional[Connection] = None,
    ) -> Optional[BlindedSignature]:
        """Look up a signed promise across canonical and legacy mixed-case encodings."""
        for b_key in candidate_bs:
            sig = await self.get_blind_signature(db=db, b_=b_key, conn=conn)
            if sig is not None:
                return sig
        return None

    @abstractmethod
    async def get_outputs(
        self,
        *,
        db: Database,
        b_s: List[str],
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]: ...

    async def get_outputs_for_blinded_keys(
        self,
        *,
        db: Database,
        exact_bs: List[str],
        lower_bs: List[str],
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]:
        """Look up stored outputs across canonical and legacy mixed-case encodings."""
        return await self.get_outputs(db=db, b_s=exact_bs, conn=conn)

    @abstractmethod
    async def store_mint_quote(
        self,
        *,
        quote: MintQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def get_mint_quote(
        self,
        *,
        quote_id: Optional[str] = None,
        checking_id: Optional[str] = None,
        request: Optional[str] = None,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MintQuote]: ...

    @abstractmethod
    async def get_mint_quote_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MintQuote]: ...

    @abstractmethod
    async def update_mint_quote(
        self,
        *,
        quote: MintQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def store_melt_quote(
        self,
        *,
        quote: MeltQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def get_melt_quote(
        self,
        *,
        quote_id: Optional[str] = None,
        checking_id: Optional[str] = None,
        request: Optional[str] = None,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MeltQuote]: ...

    @abstractmethod
    async def get_melt_quotes_by_checking_id(
        self,
        *,
        checking_id: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]: ...

    @abstractmethod
    async def get_melt_quotes_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]: ...

    @abstractmethod
    async def get_melt_quote_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MeltQuote]: ...

    @abstractmethod
    async def update_melt_quote(
        self,
        *,
        quote: MeltQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def store_balance_log(
        self,
        backend_balance: Amount,
        keyset_balance: Amount,
        keyset_fees_paid: Amount,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None: ...

    @abstractmethod
    async def get_last_balance_log_entry(
        self,
        *,
        unit: Unit,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> MintBalanceLogEntry | None: ...


class LedgerCrudSqlite(LedgerCrud):
    """Implementation of LedgerCrud for sqlite.

    Args:
        LedgerCrud (ABC): Abstract base class for LedgerCrud.
    """

    async def store_blinded_message(
        self,
        *,
        db: Database,
        amount: int,
        b_: str,
        id: str,
        mint_id: Optional[str] = None,
        melt_id: Optional[str] = None,
        swap_id: Optional[str] = None,
        order_index: int = 0,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("promises")}
            (amount, b_, id, created, mint_quote, melt_quote, swap_id, order_index)
            VALUES (:amount, :b_, :id, :created, :mint_quote, :melt_quote, :swap_id, :order_index)
            """,
            {
                "amount": amount,
                "b_": b_,
                "id": id,
                "created": db.to_timestamp(db.timestamp_now_str()),
                "mint_quote": mint_id,
                "melt_quote": melt_id,
                "swap_id": swap_id,
                "order_index": order_index,
            },
        )

    async def get_mint_quote_outputs(
        self,
        *,
        db: Database,
        mint_id: str,
        b_s: List[str],
        conn: Optional[Connection] = None,
    ) -> Optional[List[Tuple[int, BlindedMessage]]]:
        if not b_s:
            return []
        placeholders = ",".join(f":b_{i}" for i in range(len(b_s)))
        params: Dict[str, Any] = {"mint_id": mint_id}
        params.update({f"b_{i}": b_ for i, b_ in enumerate(b_s)})
        rows = await (conn or db).fetchall(
            f"""
            SELECT * from {db.table_with_schema("promises")}
            WHERE b_ IN ({placeholders}) AND mint_quote = :mint_id
            """,
            params,
        )
        if not rows:
            return []
        result = [
            (int(r["order_index"] or 0), BlindedMessage.from_row(r)) for r in rows
        ]
        result.sort(key=lambda item: (item[0], item[1].B_))
        return result

    async def get_blinded_messages_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        signed: bool = False,
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]:
        rows = await (conn or db).fetchall(
            f"""
            SELECT * from {db.table_with_schema("promises")}
            WHERE melt_quote = :melt_id
                AND c_ IS {"NOT NULL" if signed else "NULL"}
            ORDER BY order_index ASC
            """,
            {"melt_id": melt_id},
        )
        return [BlindedMessage.from_row(r) for r in rows] if rows else []

    async def get_blind_signatures_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        conn: Optional[Connection] = None,
    ) -> List[BlindedSignature]:
        rows = await (conn or db).fetchall(
            f"""
                SELECT * from {db.table_with_schema("promises")}
                WHERE melt_quote = :melt_id AND c_ IS NOT NULL
                ORDER BY order_index ASC
                """,
            {"melt_id": melt_id},
        )
        return [BlindedSignature.from_row(r) for r in rows] if rows else []  # type: ignore

    async def delete_blinded_messages_melt_id(
        self,
        *,
        db: Database,
        melt_id: str,
        conn: Optional[Connection] = None,
    ) -> None:
        """Deletes a blinded message (promise) that has not been signed yet (c_ is NULL) with the given quote ID."""
        await (conn or db).execute(
            f"""
            DELETE FROM {db.table_with_schema("promises")}
            WHERE melt_quote = :melt_id AND c_ IS NULL
            """,
            {
                "melt_id": melt_id,
            },
        )

    async def update_blinded_message_signature(
        self,
        *,
        db: Database,
        amount: int,
        b_: str,
        c_: str,
        conn: Optional[Connection] = None,
    ) -> None:
        existing = await (conn or db).fetchone(
            f"""
                SELECT * from {db.table_with_schema("promises")}
                WHERE b_ = :b_
                """,
            {"b_": str(b_)},
        )
        if existing is None:
            raise ValueError("blinded message does not exist")

        await (conn or db).execute(
            f"""
            UPDATE {db.table_with_schema("promises")}
            SET amount = :amount, c_ = :c_, signed_at = :signed_at
            WHERE b_ = :b_;
            """,
            {
                "b_": b_,
                "amount": amount,
                "c_": c_,
                "signed_at": db.to_timestamp(db.timestamp_now_str()),
            },
        )

    async def update_melt_blinded_message_signature(
        self,
        *,
        db: Database,
        melt_id: str,
        amount: int,
        raw_b: str,
        normalized_b: str,
        c_: str,
        order_index: int = 0,
        conn: Optional[Connection] = None,
    ) -> None:
        if (
            getattr(self.update_blinded_message_signature, "__func__", None)
            is not LedgerCrudSqlite.update_blinded_message_signature
        ):
            await self.update_blinded_message_signature(
                db=db, amount=amount, b_=raw_b, c_=c_, conn=conn
            )
            return
        existing = await (conn or db).fetchone(
            f"""
            SELECT b_ from {db.table_with_schema("promises")}
            WHERE b_ = :b_ AND melt_quote = :melt_id
            """,
            {"b_": raw_b, "melt_id": melt_id},
        )
        if existing is None and normalized_b != raw_b:
            existing = await (conn or db).fetchone(
                f"""
                SELECT b_ from {db.table_with_schema("promises")}
                WHERE b_ = :b_ AND melt_quote = :melt_id
                """,
                {"b_": normalized_b, "melt_id": melt_id},
            )
        if existing is None:
            raise ValueError("blinded message does not exist")
        owned_b = str(existing["b_"])
        target_b = normalized_b
        if owned_b != normalized_b:
            conflict = await (conn or db).fetchone(
                f"""
                SELECT 1 from {db.table_with_schema("promises")}
                WHERE b_ = :b_
                """,
                {"b_": normalized_b},
            )
            if conflict is not None:
                target_b = owned_b
        await (conn or db).execute(
            f"""
            UPDATE {db.table_with_schema("promises")}
            SET amount = :amount, b_ = :target_b, c_ = :c_, signed_at = :signed_at
            WHERE b_ = :owned_b AND melt_quote = :melt_id
            """,
            {
                "owned_b": owned_b,
                "target_b": target_b,
                "melt_id": melt_id,
                "amount": amount,
                "c_": c_,
                "signed_at": db.to_timestamp(db.timestamp_now_str()),
            },
        )

    async def get_blind_signature(
        self,
        *,
        db: Database,
        b_: str,
        conn: Optional[Connection] = None,
    ) -> Optional[BlindedSignature]:
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("promises")}
            WHERE b_ = :b_ AND c_ IS NOT NULL
            """,
            {"b_": str(b_)},
        )
        return BlindedSignature.from_row(row) if row else None  # type: ignore

    async def get_blind_signature_for_point(
        self,
        *,
        db: Database,
        candidate_bs: List[str],
        lower_bs: List[str],
        conn: Optional[Connection] = None,
    ) -> Optional[BlindedSignature]:
        for b_key in candidate_bs:
            sig = await self.get_blind_signature(db=db, b_=b_key, conn=conn)
            if sig is not None:
                return sig
        if (
            not lower_bs
            or getattr(self.get_blind_signature, "__func__", None)
            is not LedgerCrudSqlite.get_blind_signature
        ):
            return None
        range_clauses: List[str] = []
        lower_placeholders: List[str] = []
        params: Dict[str, Any] = {}
        r_idx = 0
        for c_idx, low_b in enumerate(lower_bs):
            lower_placeholders.append(f":low_{c_idx}")
            params[f"low_{c_idx}"] = low_b
            max_alpha = 2 if len(low_b) > 66 else 3
            for lo, hi in _hex_prefix_ranges(low_b, max_alpha=max_alpha):
                range_clauses.append(f"(b_ >= :lo_{r_idx} AND b_ <= :hi_{r_idx})")
                params[f"lo_{r_idx}"] = lo
                params[f"hi_{r_idx}"] = hi
                r_idx += 1
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("promises")}
            WHERE ({" OR ".join(range_clauses)})
                AND LOWER(b_) IN ({", ".join(lower_placeholders)})
                AND c_ IS NOT NULL
            ORDER BY order_index ASC, b_ ASC
            """,
            params,
        )
        return BlindedSignature.from_row(row) if row else None  # type: ignore

    async def get_outputs(
        self,
        *,
        db: Database,
        b_s: List[str],
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]:
        rows = await (conn or db).fetchall(
            f"""
            SELECT * from {db.table_with_schema("promises")}
            WHERE b_ IN ({",".join([f":b_{i}" for i in range(len(b_s))])})
            """,
            {f"b_{i}": b_s[i] for i in range(len(b_s))},
        )
        # could be unsigned (BlindedMessage) or signed (BlindedSignature), but BlindedMessage is a subclass of BlindedSignature
        return [BlindedMessage.from_row(r) for r in rows] if rows else []  # type: ignore

    async def get_outputs_for_blinded_keys(
        self,
        *,
        db: Database,
        exact_bs: List[str],
        lower_bs: List[str],
        conn: Optional[Connection] = None,
    ) -> List[BlindedMessage]:
        if (
            getattr(self.get_outputs, "__func__", None)
            is not LedgerCrudSqlite.get_outputs
        ):
            return await self.get_outputs(db=db, b_s=exact_bs, conn=conn)
        if not lower_bs:
            return []
        collected: List[BlindedMessage] = []
        seen_bs: set[str] = set()
        chunk_size = 32
        for start in range(0, len(lower_bs), chunk_size):
            chunk = lower_bs[start : start + chunk_size]
            range_clauses: List[str] = []
            lower_placeholders: List[str] = []
            params: Dict[str, Any] = {}
            r_idx = 0
            for c_idx, low_b in enumerate(chunk):
                lower_placeholders.append(f":low_{c_idx}")
                params[f"low_{c_idx}"] = low_b
                max_alpha = 2 if len(low_b) > 66 else 3
                for lo, hi in _hex_prefix_ranges(low_b, max_alpha=max_alpha):
                    range_clauses.append(f"(b_ >= :lo_{r_idx} AND b_ <= :hi_{r_idx})")
                    params[f"lo_{r_idx}"] = lo
                    params[f"hi_{r_idx}"] = hi
                    r_idx += 1
            rows = await (conn or db).fetchall(
                f"""
                SELECT * from {db.table_with_schema("promises")}
                WHERE ({" OR ".join(range_clauses)})
                    AND LOWER(b_) IN ({", ".join(lower_placeholders)})
                """,
                params,
            )
            for row in rows:
                msg = BlindedMessage.from_row(row)
                if msg.B_ not in seen_bs:
                    seen_bs.add(msg.B_)
                    collected.append(msg)
        return collected

    async def invalidate_proof(
        self,
        *,
        db: Database,
        proof: Proof,
        quote_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("proofs_used")}
            (amount, c, secret, y, id, witness, created, melt_quote)
            VALUES (:amount, :c, :secret, :y, :id, :witness, :created, :melt_quote)
            """,
            {
                "amount": proof.amount,
                "c": proof.C,
                "secret": proof.secret,
                "y": proof.Y,
                "id": proof.id,
                "witness": proof.witness,
                "created": db.to_timestamp(db.timestamp_now_str()),
                "melt_quote": quote_id,
            },
        )

    async def get_all_melt_quotes_from_pending_proofs(
        self,
        *,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]:
        rows = await (conn or db).fetchall(
            f"""
            SELECT * from {db.table_with_schema("melt_quotes")} WHERE quote in (
                SELECT DISTINCT melt_quote FROM {db.table_with_schema("proofs_pending")}
                WHERE melt_quote IS NOT NULL
            )
            """
        )
        return [MeltQuote.from_row(r) for r in rows]  # type: ignore

    async def get_pending_proofs_for_quote(
        self,
        *,
        quote_id: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]:
        rows = await (conn or db).fetchall(
            f"""
            SELECT * from {db.table_with_schema("proofs_pending")}
            WHERE melt_quote = :quote_id
            """,
            {"quote_id": quote_id},
        )
        return [_proof_from_row(r) for r in rows]

    async def get_proofs_pending(
        self,
        *,
        Ys: List[str],
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]:
        query = f"""
        SELECT * from {db.table_with_schema("proofs_pending")}
        WHERE y IN ({",".join([f":y_{i}" for i in range(len(Ys))])})
        """
        values = {f"y_{i}": Ys[i] for i in range(len(Ys))}
        rows = await (conn or db).fetchall(query, values)
        return [_proof_from_row(r) for r in rows]

    async def set_proof_pending(
        self,
        *,
        db: Database,
        proof: Proof,
        quote_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("proofs_pending")}
            (amount, c, secret, y, id, witness, created, melt_quote)
            VALUES (:amount, :c, :secret, :y, :id, :witness, :created, :melt_quote)
            """,
            {
                "amount": proof.amount,
                "c": proof.C,
                "secret": proof.secret,
                "y": proof.Y,
                "id": proof.id,
                "witness": proof.witness,
                "created": db.to_timestamp(db.timestamp_now_str()),
                "melt_quote": quote_id,
            },
        )

    async def unset_proof_pending(
        self,
        *,
        proof: Proof,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            DELETE FROM {db.table_with_schema("proofs_pending")}
            WHERE secret = :secret
            """,
            {"secret": proof.secret},
        )

    async def store_mint_quote(
        self,
        *,
        quote: MintQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("mint_quotes")}
            (quote, method, request, checking_id, unit, amount, state, created_time, paid_time, issued_time, last_checked, pubkey, amount_paid, amount_issued, updated_at)
            VALUES (:quote, :method, :request, :checking_id, :unit, :amount, :state, :created_time, :paid_time, :issued_time, :last_checked, :pubkey, :amount_paid, :amount_issued, :updated_at)
            """,
            {
                "quote": quote.quote,
                "method": quote.method,
                "request": quote.request,
                "checking_id": quote.checking_id,
                "unit": quote.unit,
                "amount": quote.amount,
                "state": quote.state.value,
                "created_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.created_time) or ""
                ),
                "paid_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.paid_time) or ""
                )
                if quote.paid_time
                else None,
                "issued_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.issued_time) or ""
                )
                if quote.issued_time
                else None,
                "last_checked": db.to_timestamp(
                    db.timestamp_from_seconds(quote.last_checked) or ""
                )
                if quote.last_checked
                else None,
                "pubkey": quote.pubkey or None,
                "amount_paid": quote.amount_paid,
                "amount_issued": quote.amount_issued,
                "updated_at": db.to_timestamp(
                    db.timestamp_from_seconds(quote.updated_at) or ""
                )
                if quote.updated_at
                else None,
            },
        )

    async def get_mint_quote(
        self,
        *,
        quote_id: Optional[str] = None,
        checking_id: Optional[str] = None,
        request: Optional[str] = None,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MintQuote]:
        clauses = []
        values: Dict[str, Any] = {}
        if quote_id:
            clauses.append("quote = :quote_id")
            values["quote_id"] = quote_id
        if checking_id:
            clauses.append("checking_id = :checking_id")
            values["checking_id"] = checking_id
        if request:
            clauses.append("request = :request")
            values["request"] = request
        if not any(clauses):
            raise ValueError("No search criteria")
        where = f"WHERE {' AND '.join(clauses)}"
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("mint_quotes")}
            {where}
            """,
            values,
        )
        if row is None:
            return None
        return MintQuote.from_row(row) if row else None  # type: ignore

    async def get_mint_quote_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MintQuote]:
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("mint_quotes")}
            WHERE request = :request
            """,
            {"request": request},
        )
        return MintQuote.from_row(row) if row else None  # type: ignore

    async def update_mint_quote(
        self,
        *,
        quote: MintQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"UPDATE {db.table_with_schema('mint_quotes')} SET state = :state, paid_time = :paid_time, issued_time = :issued_time, last_checked = :last_checked, amount_paid = :amount_paid, amount_issued = :amount_issued, updated_at = :updated_at WHERE quote = :quote",
            {
                "state": quote.state.value,
                "paid_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.paid_time) or ""
                )
                if quote.paid_time
                else None,
                "issued_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.issued_time) or ""
                )
                if quote.issued_time
                else None,
                "last_checked": db.to_timestamp(
                    db.timestamp_from_seconds(quote.last_checked) or ""
                )
                if quote.last_checked
                else None,
                "amount_paid": quote.amount_paid,
                "amount_issued": quote.amount_issued,
                "updated_at": db.to_timestamp(
                    db.timestamp_from_seconds(quote.updated_at) or ""
                )
                if quote.updated_at
                else None,
                "quote": quote.quote,
            },
        )

    async def try_update_mint_quote_last_checked(
        self,
        *,
        quote_id: str,
        last_checked: int,
        rate_limit: int,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> bool:
        threshold = last_checked - rate_limit
        threshold_ts = db.to_timestamp(db.timestamp_from_seconds(threshold) or "")
        now_ts = db.to_timestamp(db.timestamp_from_seconds(last_checked) or "")
        result = await (conn or db).execute(
            f"""UPDATE {db.table_with_schema("mint_quotes")}
                SET last_checked = :now
                WHERE quote = :quote
                  AND (last_checked IS NULL OR last_checked < :threshold)""",
            {
                "now": now_ts,
                "quote": quote_id,
                "threshold": threshold_ts,
            },
        )
        return result.rowcount > 0

    async def store_melt_quote(
        self,
        *,
        quote: MeltQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("melt_quotes")}
            (quote, method, request, checking_id, unit, amount, fee_reserve, state, created_time, paid_time, fee_paid, proof, expiry)
            VALUES (:quote, :method, :request, :checking_id, :unit, :amount, :fee_reserve, :state, :created_time, :paid_time, :fee_paid, :proof, :expiry)
            """,
            {
                "quote": quote.quote,
                "method": quote.method,
                "request": quote.request,
                "checking_id": quote.checking_id,
                "unit": quote.unit,
                "amount": quote.amount,
                "fee_reserve": quote.fee_reserve or 0,
                "state": quote.state.value,
                "created_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.created_time) or ""
                ),
                "paid_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.paid_time) or ""
                )
                if quote.paid_time
                else None,
                "fee_paid": quote.fee_paid,
                "proof": quote.payment_preimage,
                "expiry": db.to_timestamp(
                    db.timestamp_from_seconds(quote.expiry) or ""
                ),
            },
        )

    async def get_melt_quote(
        self,
        *,
        quote_id: Optional[str] = None,
        checking_id: Optional[str] = None,
        request: Optional[str] = None,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MeltQuote]:
        clauses = []
        values: Dict[str, Any] = {}
        if quote_id:
            clauses.append("quote = :quote_id")
            values["quote_id"] = quote_id
        if checking_id:
            clauses.append("checking_id = :checking_id")
            values["checking_id"] = checking_id
        if request:
            clauses.append("request = :request")
            values["request"] = request
        if not any(clauses):
            raise ValueError("No search criteria")
        where = f"WHERE {' AND '.join(clauses)}"
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("melt_quotes")}
            {where}
            """,
            values,
        )

        change = None
        if row:
            change = await self.get_blind_signatures_melt_id(
                db=db, melt_id=row["quote"], conn=conn
            )

        return MeltQuote.from_row(row, change) if row else None  # type: ignore

    async def get_melt_quote_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Optional[MeltQuote]:
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("melt_quotes")}
            WHERE request = :request
            """,
            {"request": request},
        )
        return MeltQuote.from_row(row) if row else None  # type: ignore

    async def update_melt_quote(
        self,
        *,
        quote: MeltQuote,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            UPDATE {db.table_with_schema("melt_quotes")} SET state = :state, fee_paid = :fee_paid, paid_time = :paid_time, proof = :proof, checking_id = :checking_id, attempt = :attempt, melt_lock = :melt_lock, melt_lock_expires_at = :melt_lock_expires_at, payment_uncertain = :payment_uncertain WHERE quote = :quote
            """,
            {
                "state": quote.state.value,
                "fee_paid": quote.fee_paid,
                "paid_time": db.to_timestamp(
                    db.timestamp_from_seconds(quote.paid_time) or ""
                )
                if quote.paid_time
                else None,
                "proof": quote.payment_preimage,
                "quote": quote.quote,
                "checking_id": quote.checking_id,
                "attempt": quote.attempt,
                "melt_lock": quote.melt_lock,
                "melt_lock_expires_at": quote.melt_lock_expires_at,
                "payment_uncertain": int(quote.payment_uncertain),
            },
        )

    async def store_keyset(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        conn: Optional[Connection] = None,
    ) -> None:
        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("keysets")}
            (id, seed, encrypted_seed, seed_encryption_method, derivation_path, valid_from, valid_to, first_seen, active, version, unit, input_fee_ppk, amounts, balance, final_expiry)
            VALUES (:id, :seed, :encrypted_seed, :seed_encryption_method, :derivation_path, :valid_from, :valid_to, :first_seen, :active, :version, :unit, :input_fee_ppk, :amounts, :balance, :final_expiry)
            """,
            {
                "id": keyset.id,
                "seed": "" if keyset.encrypted_seed else keyset.seed,
                "encrypted_seed": keyset.encrypted_seed,
                "seed_encryption_method": keyset.seed_encryption_method,
                "derivation_path": keyset.derivation_path,
                "valid_from": db.to_timestamp(
                    keyset.valid_from or db.timestamp_now_str()
                ),
                "valid_to": db.to_timestamp(keyset.valid_to or db.timestamp_now_str()),
                "first_seen": db.to_timestamp(
                    keyset.first_seen or db.timestamp_now_str()
                ),
                "active": True,
                "version": keyset.version,
                "unit": keyset.unit.name,
                "input_fee_ppk": keyset.input_fee_ppk,
                "amounts": json.dumps(keyset.amounts),
                "balance": keyset.balance,
                "final_expiry": keyset.final_expiry,  # NEW: Store final expiry
            },
        )

    async def _store_keyset_accounting(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        balance_delta: int = 0,
        fees_delta: int = 0,
        event_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> bool:
        if not balance_delta and not fees_delta:
            return False
        result = await (conn or db).execute(
            f"""INSERT INTO {db.table_with_schema("keyset_accounting")}
                (event_id, keyset_id, balance_delta, fees_delta)
                SELECT :event_id, id, :balance_delta, :fees_delta
                FROM {db.table_with_schema("keysets")} WHERE id = :keyset_id""",
            {
                "event_id": event_id or uuid.uuid4().hex,
                "keyset_id": keyset.id,
                "balance_delta": balance_delta,
                "fees_delta": fees_delta,
            },
        )
        return bool(getattr(result, "rowcount", 1))

    async def bump_keyset_balance(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> None:
        await self._store_keyset_accounting(
            db=db, keyset=keyset, balance_delta=amount, conn=conn
        )

    async def bump_keyset_balance_for_attempt(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        event_id: str,
        conn: Optional[Connection] = None,
    ) -> bool:
        if (
            getattr(self.bump_keyset_balance, "__func__", None)
            is not LedgerCrudSqlite.bump_keyset_balance
        ):
            await self.bump_keyset_balance(
                db=db, keyset=keyset, amount=amount, conn=conn
            )
            return False
        if not amount:
            return False
        inserted = await self._store_keyset_accounting(
            db=db,
            keyset=keyset,
            balance_delta=amount,
            event_id=event_id,
            conn=conn,
        )
        if not inserted:
            raise TransactionError(f"keyset {keyset.id} not found")
        return True

    async def has_keyset_accounting_event(
        self,
        *,
        db: Database,
        event_id: str,
        conn: Optional[Connection] = None,
    ) -> bool:
        row = await (conn or db).fetchone(
            f"""SELECT 1 FROM {db.table_with_schema("keyset_accounting")}
                WHERE event_id = :event_id""",
            {"event_id": event_id},
        )
        return row is not None

    async def try_debit_keyset_balance(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> bool:
        """Check the observed balance without locking a shared keyset row."""
        if amount <= 0:
            raise ValueError("Keyset balance debit amount must be positive")
        async with db.get_connection(conn) as conn:
            balance, _ = await self.get_balance(keyset, db, conn)
            if balance.amount < amount:
                return False
            await self.bump_keyset_balance(
                db=db, keyset=keyset, amount=-amount, conn=conn
            )
        return True

    async def bump_keyset_fees_paid(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        amount: int,
        conn: Optional[Connection] = None,
    ) -> None:
        await self._store_keyset_accounting(
            db=db, keyset=keyset, fees_delta=amount, conn=conn
        )

    async def flush_keyset_accounting(
        self, *, db: Database, batch_size: int = 1000
    ) -> int:
        """Apply and remove one batch atomically, without a timestamp watermark."""
        if batch_size <= 0:
            raise ValueError("Accounting batch size must be positive")
        # PostgreSQL workers claim disjoint event rows. SQLite already has a
        # single writer; other backends use the existing table-lock fallback.
        locks = [] if db.type == POSTGRES else [LockOptions(table="keyset_accounting")]
        async with db.get_connection(locks=locks) as conn:
            suffix = " FOR UPDATE SKIP LOCKED" if db.type == POSTGRES else ""
            rows = await conn.fetchall(
                f"""SELECT event_id, keyset_id, balance_delta, fees_delta
                    FROM {db.table_with_schema("keyset_accounting")}
                    ORDER BY event_id LIMIT :batch_size{suffix}""",
                {"batch_size": batch_size},
            )
            totals: Dict[str, Tuple[int, int]] = {}
            for row in rows:
                balance, fees = totals.get(row["keyset_id"], (0, 0))
                totals[row["keyset_id"]] = (
                    balance + int(row["balance_delta"]),
                    fees + int(row["fees_delta"]),
                )
            for keyset_id, (balance, fees) in sorted(totals.items()):
                result = await conn.execute(
                    f"""UPDATE {db.table_with_schema("keysets")}
                        SET balance = balance + :balance,
                            fees_paid = fees_paid + :fees
                        WHERE id = :id""",
                    {"id": keyset_id, "balance": balance, "fees": fees},
                )
                if result.rowcount != 1:
                    raise ValueError(f"Accounting keyset not found: {keyset_id}")
            if rows:
                parameters = {f"id_{i}": row["event_id"] for i, row in enumerate(rows)}
                placeholders = ", ".join(f":{name}" for name in parameters)
                await conn.execute(
                    f"DELETE FROM {db.table_with_schema('keyset_accounting')} "
                    f"WHERE event_id IN ({placeholders})",
                    parameters,
                )
        return len(rows)

    async def get_balance(
        self,
        keyset: MintKeyset,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> Tuple[Amount, Amount]:
        row = await (conn or db).fetchone(
            f"""
            SELECT balance, fees_paid FROM {db.table_with_schema("keyset_accounting_totals")}
            WHERE id = :id
            """,
            {
                "id": keyset.id,
            },
        )

        if row is None:
            return Amount(keyset.unit, 0), Amount(keyset.unit, 0)

        return Amount(keyset.unit, int(row["balance"])), Amount(
            keyset.unit, int(row["fees_paid"])
        )

    async def get_keyset(
        self,
        *,
        db: Database,
        id: Optional[str] = None,
        derivation_path: Optional[str] = None,
        seed: Optional[str] = None,
        unit: Optional[str] = None,
        active: Optional[bool] = None,
        conn: Optional[Connection] = None,
    ) -> List[MintKeyset]:
        clauses = []
        values: Dict = {}
        if active is not None:
            clauses.append("k.active = :active")
            values["active"] = active
        if id is not None:
            clauses.append("k.id = :id")
            values["id"] = id
        if derivation_path is not None:
            clauses.append("k.derivation_path = :derivation_path")
            values["derivation_path"] = derivation_path
        if seed is not None:
            clauses.append("k.seed = :seed")
            values["seed"] = seed
        if unit is not None:
            clauses.append("k.unit = :unit")
            values["unit"] = unit
        where = ""
        if clauses:
            where = f"WHERE {' AND '.join(clauses)}"

        rows = await (conn or db).fetchall(  # type: ignore
            f"""
            SELECT k.*, a.balance AS current_balance, a.fees_paid AS current_fees_paid
            FROM {db.table_with_schema("keysets")} AS k
            JOIN {db.table_with_schema("keyset_accounting_totals")} AS a ON a.id = k.id
            {where}
            """,
            values,
        )
        keysets = []
        for row in rows:
            keyset = MintKeyset.from_row(row)
            keyset.balance = int(row["current_balance"])
            keyset.fees_paid = int(row["current_fees_paid"])
            keysets.append(keyset)
        return keysets

    async def update_keyset(
        self,
        *,
        db: Database,
        keyset: MintKeyset,
        conn: Optional[Connection] = None,
    ) -> None:
        logger.debug(f"Updating keyset {keyset.id}, which has {keyset.active = }")
        await (conn or db).execute(
            f"""
            UPDATE {db.table_with_schema("keysets")}
            SET seed = :seed, encrypted_seed = :encrypted_seed, seed_encryption_method = :seed_encryption_method, derivation_path = :derivation_path, valid_from = :valid_from, valid_to = :valid_to, first_seen = :first_seen, active = :active, version = :version, unit = :unit, input_fee_ppk = :input_fee_ppk, final_expiry = :final_expiry
            WHERE id = :id
            """,
            {
                "id": keyset.id,
                "seed": "" if keyset.encrypted_seed else keyset.seed,
                "encrypted_seed": keyset.encrypted_seed,
                "seed_encryption_method": keyset.seed_encryption_method,
                "derivation_path": keyset.derivation_path,
                "valid_from": db.to_timestamp(
                    keyset.valid_from or db.timestamp_now_str()
                ),
                "valid_to": db.to_timestamp(keyset.valid_to or db.timestamp_now_str()),
                "first_seen": db.to_timestamp(
                    keyset.first_seen or db.timestamp_now_str()
                ),
                "active": keyset.active,
                "version": keyset.version,
                "unit": keyset.unit.name,
                "input_fee_ppk": keyset.input_fee_ppk,
                "balance": keyset.balance,
                "final_expiry": keyset.final_expiry,  # NEW: Update final expiry
            },
        )

    async def get_proofs_used(
        self,
        *,
        Ys: List[str],
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[Proof]:
        query = f"""
        SELECT * from {db.table_with_schema("proofs_used")}
        WHERE y IN ({",".join([f":y_{i}" for i in range(len(Ys))])})
        """
        values = {f"y_{i}": Ys[i] for i in range(len(Ys))}
        rows = await (conn or db).fetchall(query, values)
        return [_proof_from_row(r) for r in rows] if rows else []

    async def store_balance_log(
        self,
        backend_balance: Amount,
        keyset_balance: Amount,
        keyset_fees_paid: Amount,
        db: Database,
        conn: Optional[Connection] = None,
    ):
        if backend_balance.unit != keyset_balance.unit:
            raise ValueError("Units do not match")

        await (conn or db).execute(
            f"""
            INSERT INTO {db.table_with_schema("balance_log")}
            (unit, backend_balance, keyset_balance, keyset_fees_paid, time)
            VALUES (:unit, :backend_balance, :keyset_balance, :keyset_fees_paid, :time)
            """,
            {
                "unit": backend_balance.unit.name,
                "backend_balance": backend_balance.amount,
                "keyset_balance": keyset_balance.amount,
                "keyset_fees_paid": keyset_fees_paid.amount,
                "time": db.to_timestamp(db.timestamp_now_str()),
            },
        )

    async def get_last_balance_log_entry(
        self,
        *,
        unit: Unit,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> MintBalanceLogEntry | None:
        row = await (conn or db).fetchone(
            f"""
            SELECT * from {db.table_with_schema("balance_log")}
            WHERE unit = :unit
            ORDER BY time DESC
            LIMIT 1
            """,
            {"unit": unit.name},
        )

        return MintBalanceLogEntry.from_row(row) if row else None

    async def get_melt_quotes_by_checking_id(
        self,
        *,
        checking_id: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]:
        results = await (conn or db).fetchall(
            f"""
            SELECT * FROM {db.table_with_schema("melt_quotes")}
            WHERE checking_id = :checking_id
            """,
            {"checking_id": checking_id},
        )
        return [MeltQuote.from_row(row) for row in results]  # type: ignore

    async def get_melt_quotes_by_request(
        self,
        *,
        request: str,
        db: Database,
        conn: Optional[Connection] = None,
    ) -> List[MeltQuote]:
        results = await (conn or db).fetchall(
            f"""
            SELECT * FROM {db.table_with_schema("melt_quotes")}
            WHERE request = :request
            """,
            {"request": request},
        )
        return [MeltQuote.from_row(row) for row in results]  # type: ignore
