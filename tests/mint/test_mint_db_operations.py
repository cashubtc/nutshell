import asyncio
import datetime
import os
import threading
import time
from typing import List, Optional, Tuple

import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy.pool import AsyncAdaptedQueuePool, NullPool

from cashu.core import db
from cashu.core.db import (
    SQLITE_MAX_OVERFLOW,
    SQLITE_POOL_SIZE,
    Connection,
    Database,
    LockOptions,
)
from cashu.core.migrations import backup_database
from cashu.core.models import PostMeltQuoteRequest
from cashu.core.settings import EnvSettings, settings
from cashu.mint.ledger import Ledger
from cashu.wallet.wallet import Wallet
from tests.conftest import SERVER_ENDPOINT
from tests.helpers import is_github_actions, is_postgres, pay_if_regtest


async def assert_err(f, msg):
    """Compute f() and expect an error message 'msg'."""
    try:
        await f
    except Exception as exc:
        if msg not in str(exc.args[0]):
            raise Exception(f"Expected error: {msg}, got: {exc.args[0]}")
        return
    raise Exception(f"Expected error: {msg}, got no error")


async def assert_err_multiple(f, msgs: List[str]):
    """Compute f() and expect an error message 'msg'."""
    try:
        await f
    except Exception as exc:
        for msg in msgs:
            if msg in str(exc.args[0]):
                return
        raise Exception(f"Expected error: {msgs}, got: {exc.args[0]}")
    raise Exception(f"Expected error: {msgs}, got no error")


@pytest_asyncio.fixture(scope="function")
async def wallet():
    wallet = await Wallet.with_db(
        url=SERVER_ENDPOINT,
        db="test_data/wallet",
        name="wallet",
    )
    await wallet.load_mint()
    yield wallet
    await wallet.db.engine.dispose()


@pytest.mark.asyncio
async def test_db_tables(ledger: Ledger):
    async with ledger.db.connect() as conn:
        if ledger.db.type == db.SQLITE:
            tables_res = await conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            )
        elif ledger.db.type in {db.POSTGRES, db.COCKROACH}:
            tables_res = await conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema ="
                " 'public';"
            )
        tables_all: List[Tuple[str]] = tables_res.all()  # type: ignore
        tables = [t[0] for t in tables_all]
        tables_expected = [
            "dbversions",
            "keysets",
            "keyset_accounting",
            "keyset_accounting_totals",
            "proofs_used",
            "proofs_pending",
            "melt_quotes",
            "mint_quotes",
            "mint_pubkeys",
            "promises",
            "balance_log",
            "balance",
            "balance_issued",
            "balance_redeemed",
        ]

        tables.sort()
        tables_expected.sort()
        if ledger.db.type == db.SQLITE:
            # SQLite does not return views
            tables_expected.remove("balance")
            tables_expected.remove("balance_issued")
            tables_expected.remove("balance_redeemed")
            tables_expected.remove("keyset_accounting_totals")
        assert tables == tables_expected


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions and is_postgres,
    reason=(
        "Fails on GitHub Actions because pg_dump is not the same version as postgres"
    ),
)
async def test_backup_db_migration(ledger: Ledger):
    settings.db_backup_path = "./test_data/backups/"
    filepath = await backup_database(ledger.db, 999)
    assert os.path.exists(filepath)


@pytest.mark.asyncio
async def test_timestamp_now(ledger: Ledger):
    ts = ledger.db.timestamp_now_str()
    if ledger.db.type == db.SQLITE:
        assert isinstance(ts, str)
        assert int(ts) <= time.time()
    elif ledger.db.type in {db.POSTGRES, db.COCKROACH}:
        assert isinstance(ts, str)
        datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")


@pytest.mark.asyncio
async def test_db_connect(ledger: Ledger):
    async with ledger.db.connect() as conn:
        assert isinstance(conn, Connection)


@pytest.mark.asyncio
async def test_db_get_connection(ledger: Ledger):
    async with ledger.db.get_connection() as conn:
        assert isinstance(conn, Connection)


@pytest.mark.asyncio
async def test_db_get_connection_multiple_locks(ledger: Ledger):
    locks = [
        LockOptions(table="mint_quotes"),
        LockOptions(table="melt_quotes"),
    ]
    async with ledger.db.get_connection(locks=locks) as conn:
        assert isinstance(conn, Connection)


@pytest.mark.asyncio
async def test_db_get_connection_adds_locks_to_reused_connection(ledger: Ledger):
    async with ledger.db.get_connection(
        locks=[LockOptions(table="mint_quotes")]
    ) as conn:
        async with ledger.db.get_connection(
            conn=conn,
            locks=[LockOptions(table="melt_quotes")],
        ) as reused_conn:
            assert reused_conn is conn


def test_db_orders_locks_globally():
    database = object.__new__(db.Database)
    expected_order = ["keysets", "melt_quotes", "mint_quotes", "new_table"]
    locks = database._order_locks(
        [LockOptions(table=table) for table in reversed(expected_order)]
    )

    assert [lock.table for lock in locks] == expected_order


@pytest.mark.asyncio
@pytest.mark.skipif(
    not is_postgres or is_github_actions,
    reason="Requires PostgreSQL table locks",
)
async def test_db_ordered_lock_acquisition(ledger: Ledger, monkeypatch):
    first_lock_acquired = asyncio.Event()
    competing_transaction_started = asyncio.Event()
    acquired: dict[str, List[str]] = {"lock-order-a": [], "lock-order-b": []}
    acquire_lock = ledger.db._acquire_lock

    async def acquire_lock_with_barrier(conn: Connection, lock: LockOptions):
        task = asyncio.current_task()
        task_name = task.get_name() if task else ""

        if task_name == "lock-order-b" and lock.table == "melt_quotes":
            competing_transaction_started.set()

        await acquire_lock(conn, lock)
        acquired[task_name].append(lock.table)

        if task_name == "lock-order-a" and lock.table == "melt_quotes":
            first_lock_acquired.set()
            await competing_transaction_started.wait()

    monkeypatch.setattr(ledger.db, "_acquire_lock", acquire_lock_with_barrier)

    async def run_transaction(locks: List[LockOptions]):
        async with ledger.db.get_connection(locks=locks):
            pass

    transaction_a = asyncio.create_task(
        run_transaction(
            [LockOptions(table="mint_quotes"), LockOptions(table="melt_quotes")]
        ),
        name="lock-order-a",
    )
    await asyncio.wait_for(first_lock_acquired.wait(), timeout=1)

    transaction_b = asyncio.create_task(
        run_transaction(
            [LockOptions(table="melt_quotes"), LockOptions(table="mint_quotes")]
        ),
        name="lock-order-b",
    )

    await asyncio.wait_for(
        asyncio.gather(transaction_a, transaction_b),
        timeout=3,
    )

    assert acquired["lock-order-a"] == ["melt_quotes", "mint_quotes"]
    assert acquired["lock-order-b"] == ["melt_quotes", "mint_quotes"]


@pytest.mark.asyncio
@pytest.mark.skipif(is_github_actions, reason="Hangs on GitHub Actions")
async def test_db_get_connection_locked(wallet: Wallet, ledger: Ledger):
    mint_quote = await wallet.request_mint(64)

    async def get_connection():
        """This code makes sure that only the error of the second connection is raised (which we check in the assert_err)"""
        try:
            async with ledger.db.get_connection(
                locks=[LockOptions(table="mint_quotes")]
            ):
                try:
                    async with ledger.db.get_connection(
                        locks=[LockOptions(table="mint_quotes", timeout=0.1)]
                    ) as conn2:
                        # write something with conn1, we never reach this point if the lock works
                        await conn2.execute(
                            f"INSERT INTO mint_quotes (quote, amount) VALUES ('{mint_quote.quote}', 100);"
                        )
                except Exception as exc:
                    # this is expected to raise
                    raise Exception(f"conn2: {exc}")

        except Exception as exc:
            if str(exc).startswith("conn2"):
                raise exc
            else:
                raise Exception("not expected to happen")

    await assert_err(get_connection(), "failed to acquire database lock")


@pytest.mark.asyncio
@pytest.mark.skipif(
    not is_postgres or is_github_actions,
    reason="SQLite does not support row locking, and hangs on GHA",
)
async def test_db_get_connection_lock_row(wallet: Wallet, ledger: Ledger):
    mint_quote = await wallet.request_mint(64)

    async def get_connection():
        """This code makes sure that only the error of the second connection is raised (which we check in the assert_err)"""
        try:
            async with ledger.db.get_connection(
                locks=[
                    LockOptions(
                        table="mint_quotes",
                        select_statement="quote = :quote",
                        parameters={"quote": mint_quote.quote},
                        timeout=0.1,
                    )
                ],
            ) as conn1:
                await conn1.execute(
                    f"UPDATE mint_quotes SET amount=100 WHERE quote='{mint_quote.quote}';"
                )
                try:
                    async with ledger.db.get_connection(
                        locks=[
                            LockOptions(
                                table="mint_quotes",
                                select_statement="quote = :quote",
                                parameters={"quote": mint_quote.quote},
                                timeout=0.1,
                            )
                        ],
                    ) as conn2:
                        # write something with conn1, we never reach this point if the lock works
                        await conn2.execute(
                            f"UPDATE mint_quotes SET amount=101 WHERE quote='{mint_quote.quote}';"
                        )
                except Exception as exc:
                    # this is expected to raise
                    raise Exception(f"conn2: {exc}")
        except Exception as exc:
            if "conn2" in str(exc):
                raise exc
            else:
                raise Exception(f"not expected to happen: {exc}")

    await assert_err(get_connection(), "failed to acquire database lock")


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_db_verify_spent_proofs_and_set_pending_race_condition(
    wallet: Wallet, ledger: Ledger
):
    # fill wallet
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet.mint(64, quote_id=mint_quote.quote)
    assert wallet.balance == 64

    await assert_err_multiple(
        asyncio.gather(
            ledger.db_write._verify_spent_proofs_and_set_pending(
                wallet.proofs, ledger.keysets
            ),
            ledger.db_write._verify_spent_proofs_and_set_pending(
                wallet.proofs, ledger.keysets
            ),
        ),
        [
            "failed to acquire database lock",
            "proofs are pending",
        ],  # depending on how fast the database is, it can be either
    )


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_db_verify_spent_proofs_and_set_pending_delayed_no_race_condition(
    wallet: Wallet, ledger: Ledger
):
    # fill wallet
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet.mint(64, quote_id=mint_quote.quote)
    assert wallet.balance == 64

    async def delayed_verify_spent_proofs_and_set_pending():
        await asyncio.sleep(0.1)
        await ledger.db_write._verify_spent_proofs_and_set_pending(
            wallet.proofs, ledger.keysets
        )

    await assert_err(
        asyncio.gather(
            ledger.db_write._verify_spent_proofs_and_set_pending(
                wallet.proofs, ledger.keysets
            ),
            delayed_verify_spent_proofs_and_set_pending(),
        ),
        "proofs are pending",
    )


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_db_verify_spent_proofs_and_set_pending_no_race_condition_different_proofs(
    wallet: Wallet, ledger: Ledger
):
    # fill wallet
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet.mint(64, quote_id=mint_quote.quote, split=[32, 32])
    assert wallet.balance == 64
    assert len(wallet.proofs) == 2

    await asyncio.gather(
        ledger.db_write._verify_spent_proofs_and_set_pending(
            wallet.proofs[:1], ledger.keysets
        ),
        ledger.db_write._verify_spent_proofs_and_set_pending(
            wallet.proofs[1:], ledger.keysets
        ),
    )


@pytest.mark.asyncio
@pytest.mark.skipif(
    not is_postgres or is_github_actions,
    reason="SQLite does not support row locking, and hangs on GHA",
)
async def test_db_get_connection_lock_different_row(wallet: Wallet, ledger: Ledger):
    if ledger.db.type == db.SQLITE:
        pytest.skip("SQLite does not support row locking")
    # this should work since we lock two different rows
    mint_quote = await wallet.request_mint(64)
    mint_quote_2 = await wallet.request_mint(64)

    async def get_connection2():
        """This code makes sure that only the error of the second connection is raised (which we check in the assert_err)"""
        try:
            async with ledger.db.get_connection(
                locks=[
                    LockOptions(
                        table="mint_quotes",
                        select_statement="quote = :quote",
                        parameters={"quote": mint_quote.quote},
                        timeout=0.1,
                    )
                ],
            ):
                try:
                    async with ledger.db.get_connection(
                        locks=[
                            LockOptions(
                                table="mint_quotes",
                                select_statement="quote = :quote",
                                parameters={"quote": mint_quote_2.quote},
                                timeout=0.1,
                            )
                        ],
                    ) as conn2:
                        # write something with conn1, this time we should reach this block with postgres
                        quote = await ledger.crud.get_mint_quote(
                            quote_id=mint_quote_2.quote, db=ledger.db, conn=conn2
                        )
                        assert quote is not None
                        quote.amount = 100
                        await ledger.crud.update_mint_quote(
                            quote=quote, db=ledger.db, conn=conn2
                        )

                except Exception as exc:
                    # this is expected to raise
                    raise Exception(f"conn2: {exc}")

        except Exception as exc:
            if "conn2" in str(exc):
                raise exc
            else:
                raise Exception(f"not expected to happen: {exc}")

    await get_connection2()


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_db_lock_table(ledger: Ledger):
    async def acquire_table_lock():
        async with ledger.db.get_connection(
            locks=[LockOptions(table="proofs_pending", timeout=0.1)]
        ):
            pass

    async with ledger.db.connect(
        locks=[LockOptions(table="proofs_pending", timeout=0.1)]
    ) as conn:
        assert isinstance(conn, Connection)
        await assert_err(
            acquire_table_lock(),
            "failed to acquire database lock",
        )


@pytest.mark.asyncio
async def test_store_and_sign_blinded_message(ledger: Ledger):
    # Localized imports to avoid polluting module scope
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.crypto.secp import PublicKey

    # Arrange: prepare a blinded message tied to current active keyset
    amount = 8
    keyset_id = ledger.keyset.id
    B_pubkey, _ = step1_alice("test_store_and_sign_blinded_message")
    B_hex = B_pubkey.format().hex()

    # Act: store the blinded message (unsinged promise row)
    await ledger.crud.store_blinded_message(
        db=ledger.db,
        amount=amount,
        b_=B_hex,
        id=keyset_id,
    )

    # Act: compute a valid blind signature for the stored row and persist it
    private_key_amount = ledger.keyset.private_keys[amount]
    B_point = PublicKey(bytes.fromhex(B_hex))
    C_point, _, _ = step2_bob(B_point, private_key_amount)

    await ledger.crud.update_blinded_message_signature(
        db=ledger.db,
        amount=amount,
        b_=B_hex,
        c_=C_point.format().hex(),
    )

    # Assert: row is now a full promise and can be read back via get_blind_signature
    promise = await ledger.crud.get_blind_signature(db=ledger.db, b_=B_hex)
    assert promise is not None
    assert promise.amount == amount
    assert promise.C_ == C_point.format().hex()
    assert promise.id == keyset_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("keyset_id", "amount", "error"),
    [
        ("unknown-keyset", 1, "keyset unknown-keyset not found"),
        (None, 3, "does not support amount 3"),
    ],
)
async def test_generate_dleq_rejects_unavailable_key(
    ledger: Ledger, keyset_id: Optional[str], amount: int, error: str
):
    from cashu.core.base import BlindedMessage, BlindedSignature
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.errors import TransactionError

    B_, _ = step1_alice("unavailable-key")
    C_, _, _ = step2_bob(B_, ledger.keyset.private_keys[1])
    output = BlindedMessage(
        amount=amount, id=keyset_id or ledger.keyset.id, B_=B_.format().hex()
    )
    promise = BlindedSignature(
        amount=amount,
        id=keyset_id or ledger.keyset.id,
        C_=C_.format().hex(),
    )

    with pytest.raises(TransactionError, match=error):
        ledger._generate_dleq(output, promise)


@pytest.mark.asyncio
async def test_get_blinded_messages_by_melt_id(wallet: Wallet, ledger: Ledger):
    # Arrange
    from cashu.core.crypto.b_dhke import step1_alice

    amount = 8
    keyset_id = ledger.keyset.id
    # Create a real melt quote to satisfy FK on promises.melt_quote
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    melt_id = melt_quote.quote

    # Create two blinded messages
    B1, _ = step1_alice("get_by_melt_id_1")
    B2, _ = step1_alice("get_by_melt_id_2")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    # Persist as unsigned messages with proper melt_id FK
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b1_hex, id=keyset_id, melt_id=melt_id
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b2_hex, id=keyset_id, melt_id=melt_id
    )

    # Act
    rows = await ledger.crud.get_blinded_messages_melt_id(db=ledger.db, melt_id=melt_id)

    # Assert
    assert len(rows) == 2
    assert {r.B_ for r in rows} == {b1_hex, b2_hex}
    assert all(r.id == keyset_id for r in rows)


@pytest.mark.asyncio
async def test_delete_blinded_messages_by_melt_id(wallet: Wallet, ledger: Ledger):
    from cashu.core.crypto.b_dhke import step1_alice

    amount = 4
    keyset_id = ledger.keyset.id
    # Create a real melt quote to satisfy FK on promises.melt_quote
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    melt_id = melt_quote.quote

    # Create two blinded messages
    B1, _ = step1_alice("delete_by_melt_id_1")
    B2, _ = step1_alice("delete_by_melt_id_2")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    # Persist as unsigned messages
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b1_hex, id=keyset_id, melt_id=melt_id
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b2_hex, id=keyset_id, melt_id=melt_id
    )

    rows_before = await ledger.crud.get_blinded_messages_melt_id(
        db=ledger.db, melt_id=melt_id
    )
    assert len(rows_before) == 2

    # Act: delete all unsigned messages for this melt_id
    await ledger.crud.delete_blinded_messages_melt_id(db=ledger.db, melt_id=melt_id)

    # Assert: now none left for that melt_id
    rows_after = await ledger.crud.get_blinded_messages_melt_id(
        db=ledger.db, melt_id=melt_id
    )
    assert rows_after == []


@pytest.mark.asyncio
async def test_get_blinded_messages_by_melt_id_filters_signed(
    wallet: Wallet, ledger: Ledger
):
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.crypto.secp import PublicKey

    amount = 2
    keyset_id = ledger.keyset.id
    # Create a real melt quote to satisfy FK on promises.melt_quote
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    melt_id = melt_quote.quote

    B1, _ = step1_alice("filter_by_melt_id_1")
    B2, _ = step1_alice("filter_by_melt_id_2")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    # Persist two unsigned messages
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b1_hex, id=keyset_id, melt_id=melt_id
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b2_hex, id=keyset_id, melt_id=melt_id
    )

    # Sign one of them (it should no longer be returned by get_blinded_messages_melt_id which filters c_ IS NULL)
    priv = ledger.keyset.private_keys[amount]
    C_point, _, _ = step2_bob(PublicKey(bytes.fromhex(b1_hex)), priv)
    await ledger.crud.update_blinded_message_signature(
        db=ledger.db,
        amount=amount,
        b_=b1_hex,
        c_=C_point.format().hex(),
    )

    # Act
    rows = await ledger.crud.get_blinded_messages_melt_id(db=ledger.db, melt_id=melt_id)

    # Assert: only the unsigned one remains (b2_hex)
    assert len(rows) == 1
    assert rows[0].B_ == b2_hex
    assert rows[0].id == keyset_id


@pytest.mark.asyncio
async def test_store_blinded_message(ledger: Ledger):
    from cashu.core.crypto.b_dhke import step1_alice

    amount = 8
    keyset_id = ledger.keyset.id
    B_pub, _ = step1_alice("test_store_blinded_message")
    b_hex = B_pub.format().hex()

    # Act: store unsigned blinded message
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b_hex, id=keyset_id
    )

    # Assert: row exists and is unsigned (c_ IS NULL)
    async with ledger.db.connect() as conn:
        row = await conn.fetchone(
            f"SELECT amount, id, b_, c_, created FROM {ledger.db.table_with_schema('promises')} WHERE b_ = :b_",
            {"b_": b_hex},
        )
    assert row is not None
    assert int(row["amount"]) == amount
    assert row["id"] == keyset_id
    assert row["b_"] == b_hex
    assert row["c_"] is None
    assert row["created"] is not None


@pytest.mark.asyncio
async def test_update_blinded_message_signature_before_store_blinded_message_errors(
    ledger: Ledger,
):
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.crypto.secp import PublicKey

    amount = 8
    # Generate a blinded message that we will NOT store
    B_pub, _ = step1_alice("test_sign_before_store_blinded_message")
    b_hex = B_pub.format().hex()

    # Create a valid signature tuple for that blinded message
    priv = ledger.keyset.private_keys[amount]
    C_point, _, _ = step2_bob(PublicKey(bytes.fromhex(b_hex)), priv)

    # Expect a DB-level error; on SQLite/Postgres this is typically a no-op update, so this test is xfail.
    await assert_err(
        ledger.crud.update_blinded_message_signature(
            db=ledger.db,
            amount=amount,
            b_=b_hex,
            c_=C_point.format().hex(),
        ),
        "blinded message does not exist",
    )


@pytest.mark.asyncio
async def test_store_blinded_message_duplicate_b_(ledger: Ledger):
    from cashu.core.crypto.b_dhke import step1_alice

    amount = 2
    keyset_id = ledger.keyset.id
    B_pub, _ = step1_alice("test_duplicate_b_")
    b_hex = B_pub.format().hex()

    # First insert should succeed
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b_hex, id=keyset_id
    )


@pytest.mark.asyncio
async def test_get_blind_signatures_by_melt_id_returns_signed(
    wallet: Wallet, ledger: Ledger
):
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.crypto.secp import PublicKey

    amount = 4
    keyset_id = ledger.keyset.id
    # Create a real melt quote to satisfy FK on promises.melt_quote
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    melt_id = melt_quote.quote

    # Prepare two blinded messages under the same melt_id
    B1, _ = step1_alice("signed_promises_by_melt_id_1")
    B2, _ = step1_alice("signed_promises_by_melt_id_2")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b1_hex, id=keyset_id, melt_id=melt_id
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b2_hex, id=keyset_id, melt_id=melt_id
    )

    # Sign only one of them -> should be returned by get_blind_signatures_melt_id
    priv = ledger.keyset.private_keys[amount]
    C_point, _, _ = step2_bob(PublicKey(bytes.fromhex(b1_hex)), priv)
    await ledger.crud.update_blinded_message_signature(
        db=ledger.db,
        amount=amount,
        b_=b1_hex,
        c_=C_point.format().hex(),
    )

    # Act
    signed = await ledger.crud.get_blind_signatures_melt_id(
        db=ledger.db, melt_id=melt_id
    )

    # Assert: only the signed one is returned
    assert len(signed) == 1
    assert signed[0].amount == amount
    assert signed[0].id == keyset_id


@pytest.mark.asyncio
async def test_get_melt_quote_preserves_change_signatures_order(
    wallet: Wallet, ledger: Ledger
):
    from cashu.core.crypto.b_dhke import step1_alice
    from cashu.core.crypto.secp import PublicKey

    amount = 8
    keyset_id = ledger.keyset.id

    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    melt_id = melt_quote.quote

    # Create 5 blinded messages
    b_values = []
    for i in range(5):
        B, _ = step1_alice(f"melt_quote_change_{i}")
        b_values.append(B.format().hex())

    # Store them out of order of insertion, but with correct order_index
    # We will insert index 4, 1, 3, 0, 2
    insert_order = [4, 1, 3, 0, 2]
    for idx in insert_order:
        await ledger.crud.store_blinded_message(
            db=ledger.db,
            amount=amount,
            b_=b_values[idx],
            id=keyset_id,
            melt_id=melt_id,
            order_index=idx,
        )

        # Sign it right away so it is returned in change
        await ledger.crud.update_blinded_message_signature(
            db=ledger.db,
            amount=amount,
            b_=b_values[idx],
            c_=PublicKey(bytes.fromhex(b_values[idx]))
            .format()
            .hex(),  # Mock C_ just to not be NULL
        )

    # Act
    quote_db = await ledger.crud.get_melt_quote(quote_id=melt_id, db=ledger.db)

    # Assert: change contains the signed promises IN CORRECT ORDER
    assert quote_db is not None
    assert quote_db.change is not None
    assert len(quote_db.change) == 5

    # We check if we can reconstruct the original B_ mapping using the DB again (to verify test mock is valid)
    # However we can just verify that C_ values matches what we inserted
    # Since we mocked C_ to be the same as B_ in our test
    for i in range(5):
        assert (
            quote_db.change[i].C_ == b_values[i]
        ), f"Change signature at index {i} is out of order"


@pytest.mark.asyncio
async def test_get_melt_quote_includes_change_signatures(
    wallet: Wallet, ledger: Ledger
):
    from cashu.core.crypto.b_dhke import step1_alice, step2_bob
    from cashu.core.crypto.secp import PublicKey

    amount = 8
    keyset_id = ledger.keyset.id

    # Create melt quote and attach outputs/promises under its melt_id
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )

    melt_id = melt_quote.quote

    # Create two blinded messages, sign one -> becomes change
    B1, _ = step1_alice("melt_quote_change_1")
    B2, _ = step1_alice("melt_quote_change_2")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b1_hex, id=keyset_id, melt_id=melt_id
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=amount, b_=b2_hex, id=keyset_id, melt_id=melt_id
    )

    # Sign one -> should appear in change loaded by get_melt_quote
    priv = ledger.keyset.private_keys[amount]
    C_point, e, s = step2_bob(PublicKey(bytes.fromhex(b1_hex)), priv)
    await ledger.crud.update_blinded_message_signature(
        db=ledger.db,
        amount=amount,
        b_=b1_hex,
        c_=C_point.format().hex(),
    )

    # Act
    quote_db = await ledger.crud.get_melt_quote(quote_id=melt_id, db=ledger.db)

    # Assert: change contains the signed promise(s)
    assert quote_db is not None
    assert quote_db.quote == melt_id
    assert quote_db.change is not None
    assert len(quote_db.change) == 1
    assert quote_db.change[0].amount == amount
    assert quote_db.change[0].id == keyset_id

    # The public retrieval path deterministically reconstructs the dropped DLEQ.
    quote = await ledger.get_melt_quote(melt_id)
    assert quote.change is not None
    assert quote.change[0].dleq is not None
    assert quote.change[0].dleq.e == e.to_hex()
    assert quote.change[0].dleq.s == s.to_hex()


@pytest.mark.asyncio
async def test_promises_fk_constraints_enforced(ledger: Ledger):
    from cashu.core.crypto.b_dhke import step1_alice

    keyset_id = ledger.keyset.id
    B1, _ = step1_alice("fk_check_melt")
    B2, _ = step1_alice("fk_check_mint")
    b1_hex = B1.format().hex()
    b2_hex = B2.format().hex()

    # Use a single connection and enable FK enforcement on SQLite
    async with ledger.db.connect() as conn:
        # Fake melt_id should violate FK on promises.melt_quote
        await assert_err_multiple(
            ledger.crud.store_blinded_message(
                db=ledger.db,
                amount=1,
                b_=b1_hex,
                id=keyset_id,
                melt_id="nonexistent-melt-id",
                conn=conn,
            ),
            [
                "FOREIGN KEY",  # SQLite
                "violates foreign key constraint",  # Postgres
            ],
        )

    async with ledger.db.connect() as conn:
        # Fake melt_id should violate FK on promises.melt_quote
        await assert_err_multiple(
            ledger.crud.store_blinded_message(
                db=ledger.db,
                amount=1,
                b_=b2_hex,
                id=keyset_id,
                mint_id="nonexistent-mint-id",
                conn=conn,
            ),
            [
                "FOREIGN KEY",  # SQLite
                "violates foreign key constraint",  # Postgres
            ],
        )

    # Done. This test only checks FK enforcement paths.


# Tests for unique pending melt quote checking_id - concurrency and migration
@pytest.mark.asyncio
async def test_concurrent_set_melt_quote_pending_same_checking_id(ledger: Ledger):
    """Test that concurrent attempts to set quotes with same checking_id as pending are handled correctly."""
    from cashu.core.base import MeltQuote, MeltQuoteState

    checking_id = "test_checking_id_concurrent"

    # Create two quotes with the same checking_id
    quote1 = MeltQuote(
        quote="quote_id_conc_1",
        method="bolt11",
        request="lnbc123",
        checking_id=checking_id,
        unit="sat",
        amount=100,
        fee_reserve=1,
        state=MeltQuoteState.unpaid,
    )
    quote2 = MeltQuote(
        quote="quote_id_conc_2",
        method="bolt11",
        request="lnbc456",
        checking_id=checking_id,
        unit="sat",
        amount=200,
        fee_reserve=2,
        state=MeltQuoteState.unpaid,
    )

    await ledger.crud.store_melt_quote(quote=quote1, db=ledger.db)
    await ledger.crud.store_melt_quote(quote=quote2, db=ledger.db)

    # Try to set both as pending concurrently
    results = await asyncio.gather(
        ledger.db_write._set_melt_quote_pending(quote=quote1),
        ledger.db_write._set_melt_quote_pending(quote=quote2),
        return_exceptions=True,
    )

    # One should succeed, one should fail
    success_count = sum(1 for r in results if isinstance(r, MeltQuote))
    error_count = sum(1 for r in results if isinstance(r, Exception))

    assert success_count == 1, "Exactly one quote should be set as pending"
    assert error_count == 1, "Exactly one should fail"

    # The error should be about the quote already being pending
    error = next(r for r in results if isinstance(r, Exception))
    assert "Melt quote already paid or pending." in str(error)


# === CONCURRENCY TESTS FOR PARAMETERIZED ROW LOCKS ===


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_set_mint_quote_pending_same_quote(
    wallet: Wallet, ledger: Ledger
):
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    _ = await ledger.get_mint_quote(mint_quote.quote)
    # Get quote object
    quote = await ledger.crud.get_mint_quote(quote_id=mint_quote.quote, db=ledger.db)

    results = await asyncio.gather(
        ledger.db_write._set_mint_quote_pending(quote.quote),
        ledger.db_write._set_mint_quote_pending(quote.quote),
        return_exceptions=True,
    )
    success = sum(1 for r in results if not isinstance(r, Exception))
    errors = [r for r in results if isinstance(r, Exception)]
    assert success == 1, f"Expected 1 success, got {success}. Errors: {errors}"
    assert len(errors) == 1, f"Expected 1 error, got {len(errors)}"
    err_str = str(errors[0])
    assert (
        "lock" in err_str.lower()
        or "pending" in err_str.lower()
        or "locked" in err_str.lower()
    ), f"Unexpected error: {err_str}"


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_set_mint_quote_pending_different_quotes(
    wallet: Wallet, ledger: Ledger
):
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)
    _ = await ledger.get_mint_quote(mint_quote1.quote)
    _ = await ledger.get_mint_quote(mint_quote2.quote)

    results = await asyncio.gather(
        ledger.db_write._set_mint_quote_pending(mint_quote1.quote),
        ledger.db_write._set_mint_quote_pending(mint_quote2.quote),
        return_exceptions=True,
    )
    errors = [r for r in results if isinstance(r, Exception)]
    assert len(errors) == 0, f"Expected 0 errors, got: {errors}"


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_set_melt_quote_pending_same_quote(
    wallet: Wallet, ledger: Ledger
):
    mint_quote = await wallet.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    quote_db = await ledger.crud.get_melt_quote(quote_id=melt_quote.quote, db=ledger.db)

    results = await asyncio.gather(
        ledger.db_write._set_melt_quote_pending(quote_db),
        ledger.db_write._set_melt_quote_pending(quote_db),
        return_exceptions=True,
    )
    success = sum(1 for r in results if not isinstance(r, Exception))
    errors = [r for r in results if isinstance(r, Exception)]
    assert success == 1, f"Expected 1 success, got {success}. Errors: {errors}"
    assert len(errors) == 1, f"Expected 1 error, got {len(errors)}"
    err_str = str(errors[0])
    assert (
        "lock" in err_str.lower()
        or "pending" in err_str.lower()
        or "locked" in err_str.lower()
        or "paid" in err_str.lower()
    ), f"Unexpected error: {err_str}"


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_set_melt_quote_pending_different_quotes(
    wallet: Wallet, ledger: Ledger
):
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(64)
    melt_quote1 = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote1.request, unit="sat")
    )
    melt_quote2 = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote2.request, unit="sat")
    )
    quote_db1 = await ledger.crud.get_melt_quote(
        quote_id=melt_quote1.quote, db=ledger.db
    )
    quote_db2 = await ledger.crud.get_melt_quote(
        quote_id=melt_quote2.quote, db=ledger.db
    )

    results = await asyncio.gather(
        ledger.db_write._set_melt_quote_pending(quote_db1),
        ledger.db_write._set_melt_quote_pending(quote_db2),
        return_exceptions=True,
    )
    errors = [r for r in results if isinstance(r, Exception)]
    assert len(errors) == 0, f"Expected 0 errors, got: {errors}"


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_swap_same_proofs(wallet: Wallet, ledger: Ledger):
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet.mint(64, quote_id=mint_quote.quote)

    secrets, rs, _ = await wallet.generate_n_secrets(2)
    outputs, _ = wallet._construct_outputs([32, 32], secrets, rs)

    results = await asyncio.gather(
        ledger.swap(proofs=wallet.proofs, outputs=outputs),
        ledger.swap(proofs=wallet.proofs, outputs=outputs),
        return_exceptions=True,
    )

    success = sum(1 for r in results if not isinstance(r, Exception))
    errors = [r for r in results if isinstance(r, Exception)]
    assert success == 1, f"Expected 1 success, got {success}. Errors: {errors}"
    assert len(errors) == 1, f"Expected 1 error, got {len(errors)}"
    err_str = str(errors[0])
    assert (
        "lock" in err_str.lower()
        or "pending" in err_str.lower()
        or "locked" in err_str.lower()
        or "spent" in err_str.lower()
    ), f"Unexpected error: {err_str}"


@pytest.mark.asyncio
@pytest.mark.skipif(
    is_github_actions,
    reason=("Fails on GitHub Actions for regtest + SQLite"),
)
async def test_concurrent_swap_different_proofs(wallet: Wallet, ledger: Ledger):
    mint_quote = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet.mint(64, quote_id=mint_quote.quote, split=[32, 32])

    proofs1 = wallet.proofs[:1]
    proofs2 = wallet.proofs[1:]

    secrets1, rs1, _ = await wallet.generate_n_secrets(1)
    outputs1, _ = wallet._construct_outputs([32], secrets1, rs1)

    secrets2, rs2, _ = await wallet.generate_n_secrets(1)
    outputs2, _ = wallet._construct_outputs([32], secrets2, rs2)

    results = await asyncio.gather(
        ledger.swap(proofs=proofs1, outputs=outputs1),
        ledger.swap(proofs=proofs2, outputs=outputs2),
        return_exceptions=True,
    )
    errors = [r for r in results if isinstance(r, Exception)]
    assert len(errors) == 0, f"Expected 0 errors, got: {errors}"


def test_db_pool_settings_defaults_and_env(monkeypatch):
    monkeypatch.delenv("DB_POOL_SIZE", raising=False)
    monkeypatch.delenv("DB_MAX_OVERFLOW", raising=False)
    default_env = EnvSettings(_env_file=None)
    assert default_env.db_pool_size == 50
    assert default_env.db_max_overflow == 100

    monkeypatch.setenv("DB_POOL_SIZE", "8")
    monkeypatch.setenv("DB_MAX_OVERFLOW", "0")
    override_env = EnvSettings(_env_file=None)
    assert override_env.db_pool_size == 8
    assert override_env.db_max_overflow == 0

    assert settings.db_pool_size == 5
    assert settings.db_max_overflow == 10


@pytest.mark.parametrize(
    "field, invalid_value",
    [
        ("db_pool_size", 0),
        ("db_pool_size", -5),
        ("db_max_overflow", -1),
    ],
)
def test_db_pool_settings_validation(monkeypatch, field, invalid_value):
    monkeypatch.delenv("DB_POOL_SIZE", raising=False)
    monkeypatch.delenv("DB_MAX_OVERFLOW", raising=False)
    with pytest.raises(ValidationError):
        EnvSettings(_env_file=None, **{field: invalid_value})


@pytest.mark.asyncio
@pytest.mark.parametrize("cashu_dir", ["./test_data/", "/var/lib/cashu"])
async def test_postgres_database_applies_pool_settings(monkeypatch, cashu_dir):
    pg_url = "postgres://cashu:cashu@localhost:5432/cashu"
    monkeypatch.setattr(settings, "cashu_dir", cashu_dir)
    monkeypatch.setattr(settings, "db_connection_pool", True)
    monkeypatch.setattr(settings, "db_pool_size", 7)
    monkeypatch.setattr(settings, "db_max_overflow", 0)

    database = db.Database("mint", pg_url)
    try:
        assert isinstance(database.engine.pool, AsyncAdaptedQueuePool)
        assert database.engine.pool.size() == 7
        assert database.engine.pool._max_overflow == 0
    finally:
        await database.engine.dispose()

    monkeypatch.setattr(settings, "db_connection_pool", False)
    unpooled = db.Database("mint", pg_url)
    try:
        assert isinstance(unpooled.engine.pool, NullPool)
    finally:
        await unpooled.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_pool_respects_db_connection_pool_setting(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_connection_pool", True)
    pooled_db = Database("pooled", str(tmp_path))
    try:
        assert isinstance(pooled_db.engine.pool, AsyncAdaptedQueuePool)
        assert pooled_db.engine.pool.size() == SQLITE_POOL_SIZE
        assert pooled_db.engine.pool._max_overflow == SQLITE_MAX_OVERFLOW
    finally:
        await pooled_db.engine.dispose()

    monkeypatch.setattr(settings, "db_connection_pool", False)
    unpooled_db = Database("unpooled", str(tmp_path))
    try:
        assert isinstance(unpooled_db.engine.pool, NullPool)
    finally:
        await unpooled_db.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_lock_timeout_is_honored_promptly(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        await database.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
        async with database.connect(locks=[LockOptions(table="items", timeout=2)]):
            t0 = time.monotonic()
            with pytest.raises(Exception, match="failed to acquire database locks"):
                async with database.connect(
                    locks=[LockOptions(table="items", timeout=0.1)]
                ):
                    pass
            elapsed = time.monotonic() - t0
            assert elapsed < 1.0, f"expected ~0.1s timeout, waited {elapsed:.2f}s"
    finally:
        await database.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_wal_readers_do_not_block_on_writer_lock(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        await database.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val INT)")
        await database.execute("INSERT INTO items VALUES (1, 42)")

        async with database.connect(
            locks=[LockOptions(table="items", timeout=2)]
        ) as writer:
            await writer.execute("UPDATE items SET val = 99 WHERE id = 1")
            row = await asyncio.wait_for(
                database.fetchone("SELECT val FROM items WHERE id = 1"),
                timeout=1.0,
            )
            assert row is not None
            assert row["val"] == 42

        row = await database.fetchone("SELECT val FROM items WHERE id = 1")
        assert row is not None
        assert row["val"] == 99
    finally:
        await database.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_reused_connection_lock_upgrade_releases_write_lock(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        await database.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val INT)")
        await database.execute("INSERT INTO items VALUES (1, 0)")

        async with database.get_connection() as conn:
            async with database.get_connection(
                conn, locks=[LockOptions(table="items", timeout=1)]
            ) as locked_conn:
                assert locked_conn is conn
                await locked_conn.execute("UPDATE items SET val = 1 WHERE id = 1")
                with pytest.raises(Exception, match="failed to acquire database locks"):
                    async with database.connect(
                        locks=[LockOptions(table="items", timeout=0.05)]
                    ):
                        pass

        # Outer connection exited; write lock must now be free.
        async with database.connect(
            locks=[LockOptions(table="items", timeout=1)]
        ) as conn:
            await conn.execute("UPDATE items SET val = 2 WHERE id = 1")

        # Also verify lock is released if the upgraded transaction raises.
        with pytest.raises(RuntimeError, match="boom"):
            async with database.get_connection() as conn:
                async with database.get_connection(
                    conn, locks=[LockOptions(table="items", timeout=1)]
                ):
                    raise RuntimeError("boom")

        async with database.connect(
            locks=[LockOptions(table="items", timeout=1)]
        ) as conn:
            row = await conn.fetchone("SELECT val FROM items WHERE id = 1")
            assert row is not None
            assert row["val"] == 2
    finally:
        await database.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_pool_reopens_after_file_replacement(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        await database.execute("CREATE TABLE old_table (id INTEGER PRIMARY KEY)")
        await database.execute("INSERT INTO old_table VALUES (1)")

        # Replace the SQLite file on disk without disposing the engine.
        os.remove(database.path)
        for suffix in ("-wal", "-shm"):
            sidecar = database.path + suffix
            if os.path.exists(sidecar):
                os.remove(sidecar)

        fresh = Database("mint", str(tmp_path))
        try:
            await fresh.execute("CREATE TABLE new_table (id INTEGER PRIMARY KEY)")
            await fresh.execute("INSERT INTO new_table VALUES (7)")
        finally:
            await fresh.engine.dispose()

        row = await database.fetchone("SELECT id FROM new_table")
        assert row is not None
        assert row["id"] == 7
    finally:
        await database.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_concurrent_writers_stay_fifo_and_bound_threads(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        await database.execute("CREATE TABLE counter (id INTEGER PRIMARY KEY, val INT)")
        await database.execute("INSERT INTO counter VALUES (1, 0)")

        baseline_threads = threading.active_count()
        max_threads = baseline_threads
        order: list[int] = []

        async def increment(idx: int):
            nonlocal max_threads
            async with database.connect(
                locks=[LockOptions(table="counter", timeout=5)]
            ) as conn:
                max_threads = max(max_threads, threading.active_count())
                order.append(idx)
                row = await conn.fetchone("SELECT val FROM counter WHERE id = 1")
                assert row is not None
                await conn.execute(
                    "UPDATE counter SET val = :val WHERE id = 1",
                    {"val": row["val"] + 1},
                )

        tasks = [asyncio.create_task(increment(i)) for i in range(60)]
        await asyncio.gather(*tasks)

        row = await database.fetchone("SELECT val FROM counter WHERE id = 1")
        assert row is not None
        assert row["val"] == 60
        assert order == list(range(60))
        assert max_threads - baseline_threads <= SQLITE_POOL_SIZE + SQLITE_MAX_OVERFLOW
    finally:
        await database.engine.dispose()


@pytest.mark.asyncio
async def test_sqlite_pool_restores_foreign_keys_after_pragma_toggle(tmp_path):
    database = Database("mint", str(tmp_path))
    try:
        async with database.connect() as conn:
            await conn.execute("PRAGMA foreign_keys=OFF;")
            await conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
            await conn.execute("INSERT INTO parent VALUES (1)")
            # SQLite ignores PRAGMA foreign_keys=ON while a transaction is active.
            await conn.execute("PRAGMA foreign_keys=ON;")

        row = await database.fetchone("PRAGMA foreign_keys;")
        assert row is not None
        assert next(iter(row.values())) == 1
    finally:
        await database.engine.dispose()
