import asyncio
import os

import pytest
import pytest_asyncio

from cashu.core.crypto.secp import PrivateKey
from cashu.core.models import PostMintBatchRequest, PostMintQuoteCheckRequest
from cashu.core.nuts import nut20
from cashu.core.settings import settings
from cashu.mint.ledger import Ledger
from cashu.wallet.wallet import Wallet
from tests.helpers import pay_if_regtest

BASE_URL = "http://localhost:3337"


@pytest_asyncio.fixture(scope="function")
async def wallet(ledger: Ledger):
    wallet1 = await Wallet.with_db(
        url=BASE_URL,
        db="test_data/wallet_mint_api_batch",
        name="wallet_mint_api_batch",
    )
    await wallet1.load_mint()
    yield wallet1


@pytest.mark.asyncio
async def test_ledger_mint_quote_check(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    quotes = await ledger.mint_quote_check(
        PostMintQuoteCheckRequest(quotes=[mint_quote1.quote, mint_quote2.quote])
    )
    assert len(quotes) == 2
    assert quotes[0].quote == mint_quote1.quote
    assert quotes[0].amount == 64
    assert quotes[0].state.value in ["UNPAID", "PAID"]
    assert quotes[1].quote == mint_quote2.quote
    assert quotes[1].amount == 32
    assert quotes[1].state.value in ["UNPAID", "PAID"]


@pytest.mark.asyncio
async def test_ledger_mint_batch_success(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    promises = await ledger.mint_batch(
        PostMintBatchRequest(
            quotes=[mint_quote1.quote, mint_quote2.quote],
            quote_amounts=[64, 32],
            outputs=outputs,
            signatures=[sig1, sig2],
        )
    )

    assert len(promises) == 2
    assert promises[0].amount == 64
    assert promises[1].amount == 32

    quote1 = await ledger.get_mint_quote(mint_quote1.quote)
    quote2 = await ledger.get_mint_quote(mint_quote2.quote)
    assert quote1.issued_time is not None
    assert quote2.issued_time is not None


@pytest.mark.asyncio
async def test_ledger_mint_batch_wrong_amount(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote1.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([32, 32], secrets, rs)

    assert mint_quote1.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote],
                quote_amounts=[32],
                outputs=outputs,
                signatures=[sig1],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "does not match quote" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_duplicate_quotes(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote, mint_quote1.quote],
                quote_amounts=[64, 64],
                outputs=[],
                signatures=[None, None],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "Duplicate quote IDs provided" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_race(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    req = PostMintBatchRequest(
        quotes=[mint_quote1.quote, mint_quote2.quote],
        quote_amounts=[64, 32],
        outputs=outputs,
        signatures=[sig1, sig2],
    )

    results = await asyncio.gather(
        ledger.mint_batch(req), ledger.mint_batch(req), return_exceptions=True
    )

    successes = [r for r in results if not isinstance(r, Exception)]
    exceptions = [r for r in results if isinstance(r, Exception)]

    assert len(successes) == 1, f"Expected 1 success, got {len(successes)}"
    assert len(exceptions) == 1, f"Expected 1 exception, got {len(exceptions)}"


@pytest.mark.asyncio
async def test_ledger_mint_batch_race_permutations(ledger: Ledger, wallet: Wallet):
    """Test to ensure that locking order is deterministic and prevents deadlocks when two requests provide different permutations of quotes"""
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    req1 = PostMintBatchRequest(
        quotes=[mint_quote1.quote, mint_quote2.quote],
        quote_amounts=[64, 32],
        outputs=outputs,
        signatures=[sig1, sig2],
    )

    # Different permutation
    req2 = PostMintBatchRequest(
        quotes=[mint_quote2.quote, mint_quote1.quote],
        quote_amounts=[32, 64],
        outputs=outputs,
        signatures=[sig2, sig1],
    )

    results = await asyncio.gather(
        ledger.mint_batch(req1), ledger.mint_batch(req2), return_exceptions=True
    )

    successes = [r for r in results if not isinstance(r, Exception)]
    exceptions = [r for r in results if isinstance(r, Exception)]

    assert len(successes) == 1, f"Expected 1 success, got {len(successes)}"
    assert len(exceptions) == 1, f"Expected 1 exception, got {len(exceptions)}"

    # Ensure the exception is not a timeout or deadlock error but a transaction error
    assert any(
        "already pending" in str(e) or "already issued" in str(e) for e in exceptions
    ), f"Unexpected exception: {exceptions}"


@pytest.mark.asyncio
async def test_ledger_mint_batch_and_normal_mint_race(ledger: Ledger, wallet: Wallet):
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs_gen, derivation_paths = await wallet.generate_secrets_from_to(
        10000, 10002
    )
    outputs, _ = wallet._construct_outputs([64, 32], secrets[:2], rs_gen[:2])

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    req_batch = PostMintBatchRequest(
        quotes=[mint_quote1.quote, mint_quote2.quote],
        quote_amounts=[64, 32],
        outputs=outputs,
        signatures=[sig1, sig2],
    )

    outputs_normal, _ = wallet._construct_outputs([64], [secrets[2]], [rs_gen[2]])
    sig_normal = nut20.sign_mint_quote(
        mint_quote1.quote, outputs_normal, mint_quote1.privkey
    )

    results = await asyncio.gather(
        ledger.mint_batch(req_batch),
        ledger.mint(
            outputs=outputs_normal, quote_id=mint_quote1.quote, signature=sig_normal
        ),
        return_exceptions=True,
    )

    successes = [r for r in results if not isinstance(r, Exception)]
    exceptions = [r for r in results if isinstance(r, Exception)]

    assert len(successes) == 1, f"Expected 1 success, got {len(successes)}"
    assert len(exceptions) == 1, f"Expected 1 exception, got {len(exceptions)}"


def test_mint_batch_and_check_validation():
    from pydantic import ValidationError

    from cashu.core.constants import MAX_QUOTE_ID_LEN

    # 1. Check PostMintBatchRequest with too long quote ID
    long_quote = "a" * (MAX_QUOTE_ID_LEN + 1)
    with pytest.raises(ValidationError) as excinfo:
        PostMintBatchRequest(
            quotes=[long_quote],
            outputs=[],
        )
    assert "at most" in str(excinfo.value) or "max_length" in str(excinfo.value)

    # 2. Check PostMintBatchRequest with too many quotes
    too_many_quotes = ["a"] * (settings.mint_max_request_length + 1)
    with pytest.raises(ValidationError) as excinfo:
        PostMintBatchRequest(
            quotes=too_many_quotes,
            outputs=[],
        )
    assert "at most" in str(excinfo.value) or "max_length" in str(excinfo.value)

    # 3. Check PostMintQuoteCheckRequest with too long quote ID
    with pytest.raises(ValidationError) as excinfo:
        PostMintQuoteCheckRequest(
            quotes=[long_quote],
        )
    assert "at most" in str(excinfo.value) or "max_length" in str(excinfo.value)

    # 4. Check PostMintQuoteCheckRequest with too many quotes
    with pytest.raises(ValidationError) as excinfo:
        PostMintQuoteCheckRequest(
            quotes=too_many_quotes,
        )
    assert "at most" in str(excinfo.value) or "max_length" in str(excinfo.value)


@pytest.mark.asyncio
async def test_ledger_mint_batch_finalization_failure_rolls_back(
    ledger: Ledger, wallet: Wallet, monkeypatch
):
    """A failure or cancellation during batch mint finalization rolls back cleanly."""
    import asyncio

    from cashu.core.base import MintQuoteState
    from cashu.core.errors import QuoteAlreadyIssuedError

    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)
    assert (await ledger.get_mint_quote(mint_quote1.quote)).state == MintQuoteState.paid
    assert (await ledger.get_mint_quote(mint_quote2.quote)).state == MintQuoteState.paid

    secrets, rs, _ = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    req = PostMintBatchRequest(
        quotes=[mint_quote1.quote, mint_quote2.quote],
        quote_amounts=[64, 32],
        outputs=outputs,
        signatures=[sig1, sig2],
    )

    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    tracked_quotes = {mint_quote1.quote, mint_quote2.quote}
    submitted_states = []
    original_submit = ledger.events.submit

    async def record_submit(event):
        if getattr(event, "quote", None) in tracked_quotes:
            submitted_states.append((event.quote, event.state))
        await original_submit(event)

    update_mint_quote = ledger.crud.update_mint_quote
    issued_writes = 0

    async def fail_after_final_issued(*, quote, db, conn=None):
        nonlocal issued_writes
        await update_mint_quote(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            issued_writes += 1
            if issued_writes == 2:
                raise RuntimeError("failed to finalize batch mint")

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.crud, "update_mint_quote", fail_after_final_issued)
        with pytest.raises(RuntimeError, match="failed to finalize batch mint"):
            await ledger.mint_batch(req)

    assert issued_writes == 2
    assert submitted_states == []
    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before
    for quote_id in (mint_quote1.quote, mint_quote2.quote):
        quote = await ledger.get_mint_quote(quote_id)
        assert quote.state == MintQuoteState.paid

    async def cancel_after_sign(*, quote, db, conn=None):
        await update_mint_quote(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            raise asyncio.CancelledError()

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "update_mint_quote", cancel_after_sign)
        with pytest.raises(asyncio.CancelledError):
            await ledger.mint_batch(req)

    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    for quote_id in (mint_quote1.quote, mint_quote2.quote):
        quote = await ledger.get_mint_quote(quote_id)
        assert quote.state == MintQuoteState.paid

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        promises = await ledger.mint_batch(req)

    assert len(promises) == len(outputs)
    assert submitted_states == [
        (mint_quote1.quote, MintQuoteState.issued),
        (mint_quote2.quote, MintQuoteState.issued),
    ]
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 96

    secrets2, rs2, _ = await wallet.generate_secrets_from_to(10002, 10003)
    outputs2, rs2 = wallet._construct_outputs([64, 32], secrets2, rs2)
    req2 = PostMintBatchRequest(
        quotes=[mint_quote1.quote, mint_quote2.quote],
        quote_amounts=[64, 32],
        outputs=outputs2,
        signatures=[
            nut20.sign_mint_quote(mint_quote1.quote, outputs2, mint_quote1.privkey),
            nut20.sign_mint_quote(mint_quote2.quote, outputs2, mint_quote2.privkey),
        ],
    )

    with pytest.raises(QuoteAlreadyIssuedError):
        await ledger.mint_batch(req2)


@pytest.mark.asyncio
async def test_ledger_mint_batch_failed_commit_does_not_misattribute_other_batches(
    ledger: Ledger, wallet: Wallet, monkeypatch
):
    """A rolled-back batch commit does not treat overlapping batches as its own committed result."""
    from contextlib import asynccontextmanager

    from cashu.core.base import MintQuoteState

    await wallet.load_mint()
    q1 = await wallet.request_mint(64)
    q2 = await wallet.request_mint(32)
    q3 = await wallet.request_mint(32)
    q4 = await wallet.request_mint(16)
    for q in (q1, q2, q3, q4):
        await pay_if_regtest(q.request)
        assert (await ledger.get_mint_quote(q.quote)).state == MintQuoteState.paid
        assert q.privkey

    secrets_a, rs_a, _ = await wallet.generate_secrets_from_to(10100, 10101)
    outputs_a, _ = wallet._construct_outputs([64, 32], secrets_a, rs_a)
    secrets_b, rs_b, _ = await wallet.generate_secrets_from_to(10102, 10103)
    outputs_b, _ = wallet._construct_outputs([16, 32], secrets_b, rs_b)

    req_failed = PostMintBatchRequest(
        quotes=[q1.quote, q2.quote],
        quote_amounts=[64, 32],
        outputs=outputs_a,
        signatures=[
            nut20.sign_mint_quote(q1.quote, outputs_a, q1.privkey),
            nut20.sign_mint_quote(q2.quote, outputs_a, q2.privkey),
        ],
    )
    req_other_1 = PostMintBatchRequest(
        quotes=[q1.quote, q3.quote],
        quote_amounts=[64, 32],
        outputs=outputs_a,
        signatures=[
            nut20.sign_mint_quote(q1.quote, outputs_a, q1.privkey),
            nut20.sign_mint_quote(q3.quote, outputs_a, q3.privkey),
        ],
    )
    req_other_2 = PostMintBatchRequest(
        quotes=[q4.quote, q2.quote],
        quote_amounts=[16, 32],
        outputs=outputs_b,
        signatures=[
            nut20.sign_mint_quote(q4.quote, outputs_b, q4.privkey),
            nut20.sign_mint_quote(q2.quote, outputs_b, q2.privkey),
        ],
    )

    submitted_states = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    intercepted = False

    async def record_submit(event):
        if getattr(event, "quote", None) in {q1.quote, q2.quote}:
            submitted_states.append((event.quote, event.state))
        await original_submit(event)

    @asynccontextmanager
    async def rollback_then_interleave(conn=None, locks=None):
        nonlocal intercepted
        if conn is None and locks and not intercepted:
            intercepted = True
            try:
                async with original_get_connection(conn, locks=locks) as active_conn:
                    yield active_conn
                    raise RuntimeError("rolled back batch commit")
            except RuntimeError:
                await ledger.mint_batch(req_other_1)
                await ledger.mint_batch(req_other_2)
                raise
            return
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", rollback_then_interleave)
        with pytest.raises(RuntimeError, match="rolled back batch commit"):
            await ledger.mint_batch(req_failed)

    assert submitted_states == [
        (q1.quote, MintQuoteState.issued),
        (q2.quote, MintQuoteState.issued),
    ]


@pytest.mark.asyncio
async def test_ledger_mint_batch_lost_commit_ack_recovers_issued_result(
    ledger: Ledger, wallet: Wallet, monkeypatch
):
    """A batch mint whose commit succeeded before a lost acknowledgement recovers its promises after the accounting queue has been flushed."""
    from contextlib import asynccontextmanager

    from cashu.core.base import MintQuoteState

    await wallet.load_mint()
    q1 = await wallet.request_mint(64)
    q2 = await wallet.request_mint(32)
    for q in (q1, q2):
        await pay_if_regtest(q.request)
        assert (await ledger.get_mint_quote(q.quote)).state == MintQuoteState.paid
        assert q.privkey

    secrets, rs, _ = await wallet.generate_secrets_from_to(10110, 10111)
    outputs, _ = wallet._construct_outputs([64, 32], secrets, rs)
    req = PostMintBatchRequest(
        quotes=[q1.quote, q2.quote],
        quote_amounts=[64, 32],
        outputs=outputs,
        signatures=[
            nut20.sign_mint_quote(q1.quote, outputs, q1.privkey),
            nut20.sign_mint_quote(q2.quote, outputs, q2.privkey),
        ],
    )

    submitted_states = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    dropped_once = False

    async def record_submit(event):
        if getattr(event, "quote", None) in {q1.quote, q2.quote}:
            submitted_states.append((event.quote, event.state))
        await original_submit(event)

    @asynccontextmanager
    async def drop_after_commit(conn=None, locks=None):
        nonlocal dropped_once
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn
        if conn is None and locks and not dropped_once:
            dropped_once = True
            assert await ledger.crud.flush_keyset_accounting(db=ledger.db) > 0
            raise RuntimeError("lost batch commit acknowledgement")

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", drop_after_commit)
        promises = await ledger.mint_batch(req)

    assert dropped_once
    assert [p.amount for p in promises] == [64, 32]
    assert submitted_states == [
        (q1.quote, MintQuoteState.issued),
        (q2.quote, MintQuoteState.issued),
    ]


@pytest.mark.asyncio
async def test_ledger_mint_batch_missing_signature_for_locked_quote(
    ledger: Ledger, wallet: Wallet
):
    """Locked quote without signature should fail."""
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote, mint_quote2.quote],
                quote_amounts=[64, 32],
                outputs=outputs,
                signatures=[sig1, None],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "Signature" in str(e) or "signature" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_invalid_signature(ledger: Ledger, wallet: Wallet):
    """Wrong signature for locked quote should fail."""
    import os

    from cashu.core.crypto.secp import PrivateKey

    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    await pay_if_regtest(mint_quote1.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10000)
    outputs, rs = wallet._construct_outputs([64], secrets, rs)

    assert mint_quote1.privkey

    wrong_privkey = PrivateKey(os.urandom(32))
    wrong_sig = nut20.sign_mint_quote(
        mint_quote1.quote, outputs, wrong_privkey.secret.hex()
    )

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote],
                quote_amounts=[64],
                outputs=outputs,
                signatures=[wrong_sig],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "Signature" in str(e) or "signature" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_mixed_locked_unlocked(ledger: Ledger, wallet: Wallet):
    """Batch with one locked and one unlocked quote should succeed."""
    await wallet.load_mint()
    # locked quote (NUT-20 pubkey set)
    mint_quote1 = await wallet.request_mint(64)
    # unlocked quote (no pubkey -> no signature required)
    mint_quote2 = await wallet.mint_quote(32, wallet.unit)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)

    promises = await ledger.mint_batch(
        PostMintBatchRequest(
            quotes=[mint_quote1.quote, mint_quote2.quote],
            quote_amounts=[64, 32],
            outputs=outputs,
            signatures=[sig1, None],
        )
    )

    assert len(promises) == 2
    assert promises[0].amount == 64
    assert promises[1].amount == 32


@pytest.mark.asyncio
async def test_ledger_mint_batch_already_issued(ledger: Ledger, wallet: Wallet):
    """Attempting to mint already-issued quotes should fail."""
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, mint_quote2.privkey)

    await ledger.mint_batch(
        PostMintBatchRequest(
            quotes=[mint_quote1.quote, mint_quote2.quote],
            quote_amounts=[64, 32],
            outputs=outputs,
            signatures=[sig1, sig2],
        )
    )

    secrets2, rs2, derivation_paths2 = await wallet.generate_secrets_from_to(
        10002, 10003
    )
    outputs2, rs2 = wallet._construct_outputs([64, 32], secrets2, rs2)

    sig1_2 = nut20.sign_mint_quote(mint_quote1.quote, outputs2, mint_quote1.privkey)
    sig2_2 = nut20.sign_mint_quote(mint_quote2.quote, outputs2, mint_quote2.privkey)

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote, mint_quote2.quote],
                quote_amounts=[64, 32],
                outputs=outputs2,
                signatures=[sig1_2, sig2_2],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "already issued" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_empty_quotes(ledger: Ledger, wallet: Wallet):
    """Empty quotes array should fail."""
    await wallet.load_mint()

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[],
                quote_amounts=[],
                outputs=[],
                signatures=[],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "empty" in str(e).lower() or "must not be empty" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_single_quote(ledger: Ledger, wallet: Wallet):
    """Single quote batch should succeed."""
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)

    await pay_if_regtest(mint_quote1.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10000)
    outputs, rs = wallet._construct_outputs([64], secrets, rs)

    assert mint_quote1.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)

    promises = await ledger.mint_batch(
        PostMintBatchRequest(
            quotes=[mint_quote1.quote],
            quote_amounts=[64],
            outputs=outputs,
            signatures=[sig1],
        )
    )

    assert len(promises) == 1
    assert promises[0].amount == 64


@pytest.mark.asyncio
async def test_ledger_mint_quote_check_nonexistent_quote(
    ledger: Ledger, wallet: Wallet
):
    """Checking nonexistent quote should fail."""
    await wallet.load_mint()

    try:
        await ledger.mint_quote_check(
            PostMintQuoteCheckRequest(quotes=["nonexistent_quote_id"])
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "not found" in str(e)


@pytest.mark.asyncio
async def test_ledger_mint_batch_atomicity_one_invalid(ledger: Ledger, wallet: Wallet):
    """If one quote in batch is invalid, none should be minted."""
    await wallet.load_mint()
    mint_quote1 = await wallet.request_mint(64)
    mint_quote2 = await wallet.request_mint(32)

    await pay_if_regtest(mint_quote1.request)
    await pay_if_regtest(mint_quote2.request)

    secrets, rs, derivation_paths = await wallet.generate_secrets_from_to(10000, 10001)
    outputs, rs = wallet._construct_outputs([64, 32], secrets, rs)

    assert mint_quote1.privkey
    assert mint_quote2.privkey

    sig1 = nut20.sign_mint_quote(mint_quote1.quote, outputs, mint_quote1.privkey)
    # quote2 is locked but receives an invalid signature, so the whole batch must fail
    wrong_privkey = PrivateKey(os.urandom(32))
    sig2 = nut20.sign_mint_quote(mint_quote2.quote, outputs, wrong_privkey.secret.hex())

    try:
        await ledger.mint_batch(
            PostMintBatchRequest(
                quotes=[mint_quote1.quote, mint_quote2.quote],
                quote_amounts=[64, 32],
                outputs=outputs,
                signatures=[sig1, sig2],
            )
        )
        assert False, "Expected Exception"
    except Exception as e:
        assert "Signature" in str(e) or "signature" in str(e)

    q1_after = await ledger.crud.get_mint_quote(
        quote_id=mint_quote1.quote, db=ledger.db
    )
    assert q1_after.state.value == "PAID", (
        f"Quote1 should still be PAID, got {q1_after.state.value}"
    )

    secrets2, rs2, derivation_paths2 = await wallet.generate_secrets_from_to(
        10002, 10002
    )
    outputs2, rs2 = wallet._construct_outputs([64], secrets2, rs2)
    sig1_2 = nut20.sign_mint_quote(mint_quote1.quote, outputs2, mint_quote1.privkey)

    promises = await ledger.mint(
        outputs=outputs2,
        quote_id=mint_quote1.quote,
        signature=sig1_2,
    )
    assert len(promises) == 1
    assert promises[0].amount == 64
