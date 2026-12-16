import asyncio
from contextlib import asynccontextmanager

import anyio
import pytest
import pytest_asyncio
from sqlalchemy.exc import DBAPIError, IntegrityError

from cashu.core.base import (
    BlindedMessage,
    MeltQuoteState,
    MintQuoteState,
    Proof,
    Unit,
)
from cashu.core.crypto.b_dhke import hash_to_curve, step1_alice
from cashu.core.db import POSTGRES, DatabaseBusyError
from cashu.core.errors import (
    InvoiceAlreadyPaidError,
    MintingDisabledError,
    OutputsAlreadySignedError,
    OutputsArePendingError,
    ProofsAlreadySpentError,
    QuoteAlreadyIssuedError,
    QuoteExpiredError,
    QuotePendingError,
    TransactionDuplicateOutputsError,
    TransactionError,
)
from cashu.core.helpers import sum_proofs
from cashu.core.models import PostMeltQuoteRequest, PostMintQuoteRequest
from cashu.core.nuts import nut20
from cashu.core.settings import settings
from cashu.lightning.base import PaymentResult, PaymentStatusResult
from cashu.mint.crud import LedgerCrud
from cashu.mint.ledger import Ledger
from cashu.wallet.wallet import Wallet
from cashu.wallet.wallet import Wallet as Wallet1
from tests.conftest import SERVER_ENDPOINT
from tests.helpers import (
    get_fake_invoice,
    get_real_invoice,
    is_fake,
    is_regtest,
    pay_if_regtest,
)
from tests.mint.invoice_amount_helpers import make_outputs


async def assert_err(f, msg):
    """Compute f() and expect an error message 'msg'."""
    try:
        await f
    except Exception as exc:
        if msg not in str(exc.args[0]):
            raise Exception(f"Expected error: {msg}, got: {exc.args[0]}")
        return
    raise Exception(f"Expected error: {msg}, got no error")


def _unissued_proof(ledger: Ledger, amount: int, secret: str) -> Proof:
    """Create a valid proof without recording a corresponding issuance."""
    C = (
        (hash_to_curve(secret.encode()) * ledger.keyset.private_keys[amount])
        .format()
        .hex()
    )
    return Proof(id=ledger.keyset.id, amount=amount, secret=secret, C=C)


def _output(ledger: Ledger, amount: int, secret: str) -> BlindedMessage:
    B_, _ = step1_alice(secret)
    return BlindedMessage(id=ledger.keyset.id, amount=amount, B_=B_.format().hex())


@pytest_asyncio.fixture(scope="function")
async def wallet1(ledger: Ledger):
    wallet1 = await Wallet1.with_db(
        url=SERVER_ENDPOINT,
        db="test_data/wallet1",
        name="wallet1",
    )
    await wallet1.load_mint()
    yield wallet1


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_melt_internal(wallet1: Wallet, ledger: Ledger):
    # mint twice so we have enough to pay the second invoice back
    mint_quote = await wallet1.request_mint(128)
    await ledger.get_mint_quote(mint_quote.quote)
    await wallet1.mint(128, quote_id=mint_quote.quote)
    assert wallet1.balance == 128

    # create a mint quote so that we can melt to it internally
    mint_quote_to_pay = await wallet1.request_mint(64)
    invoice_payment_request = mint_quote_to_pay.request

    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=invoice_payment_request, unit="sat")
    )
    assert melt_quote.state != MeltQuoteState.paid.value
    assert melt_quote.state == MeltQuoteState.unpaid.value

    assert melt_quote.amount == 64
    assert melt_quote.fee_reserve == 0

    melt_quote_response_pre_payment = await wallet1.get_melt_quote(melt_quote.quote)
    assert melt_quote_response_pre_payment
    assert not melt_quote_response_pre_payment.state == MeltQuoteState.paid, (
        "melt quote should not be paid"
    )
    assert melt_quote_response_pre_payment.amount == 64

    melt_quote_pre_payment = await ledger.get_melt_quote(melt_quote.quote)
    assert melt_quote_pre_payment.state != MeltQuoteState.paid, (
        "melt quote should not be paid"
    )
    assert melt_quote_pre_payment.state == MeltQuoteState.unpaid

    keep_proofs, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 64)
    await ledger.melt(proofs=send_proofs, quote=melt_quote.quote)

    melt_quote_post_payment = await ledger.get_melt_quote(melt_quote.quote)
    assert melt_quote_post_payment.state == MeltQuoteState.paid, (
        "melt quote should be paid"
    )
    assert melt_quote_post_payment.state == MeltQuoteState.paid


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_melt_stores_spent_proofs_with_C(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(128)
    await ledger.get_mint_quote(mint_quote.quote)
    await wallet1.mint(128, quote_id=mint_quote.quote)

    mint_quote_to_pay = await wallet1.request_mint(64)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote_to_pay.request, unit="sat")
    )
    _, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 64)
    await ledger.melt(proofs=send_proofs, quote=melt_quote.quote)

    Ys = [p.Y for p in send_proofs]
    rows = await ledger.db.fetchall(
        f"SELECT y, c FROM {ledger.db.table_with_schema('proofs_used')} "
        f"WHERE y IN ({','.join(f':y_{i}' for i in range(len(Ys)))})",
        {f"y_{i}": y for i, y in enumerate(Ys)},
    )
    assert {r["y"]: r["c"] for r in rows} == {p.Y: p.C for p in send_proofs}

    used = await ledger.crud.get_proofs_used(Ys=Ys, db=ledger.db)
    assert {p.Y: p.C for p in used} == {p.Y: p.C for p in send_proofs}


@pytest.mark.asyncio
async def test_pending_proofs_are_read_with_C(ledger: Ledger):
    proof = _unissued_proof(ledger, 8, "pending-proof-with-C")
    await ledger.crud.set_proof_pending(db=ledger.db, proof=proof)

    pending = await ledger.crud.get_proofs_pending(Ys=[proof.Y], db=ledger.db)
    assert [p.C for p in pending] == [proof.C]


@pytest.mark.asyncio
@pytest.mark.skipif(is_fake, reason="only works with Regtest")
async def test_melt_external(wallet1: Wallet, ledger: Ledger):
    # mint twice so we have enough to pay the second invoice back
    mint_quote = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(128, quote_id=mint_quote.quote)
    assert wallet1.balance == 128

    invoice_dict = get_real_invoice(64)
    invoice_payment_request = invoice_dict["payment_request"]

    wallet_melt_quote = await wallet1.melt_quote(invoice_payment_request)
    assert wallet_melt_quote.state != MeltQuoteState.paid, (
        "mint quote should not be paid"
    )
    assert wallet_melt_quote.state == MeltQuoteState.unpaid

    total_amount = wallet_melt_quote.amount + wallet_melt_quote.fee_reserve
    _, send_proofs = await wallet1.swap_to_send(wallet1.proofs, total_amount)
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=invoice_payment_request, unit="sat")
    )

    melt_quote_response_pre_payment = await wallet1.get_melt_quote(melt_quote.quote)
    assert melt_quote_response_pre_payment
    assert melt_quote_response_pre_payment.state == MeltQuoteState.unpaid, (
        "melt quote should not be paid"
    )
    assert melt_quote_response_pre_payment.amount == melt_quote.amount

    melt_quote_pre_payment = await ledger.get_melt_quote(melt_quote.quote)
    assert melt_quote_pre_payment.state != MeltQuoteState.paid, (
        "melt quote should not be paid"
    )
    assert melt_quote_pre_payment.state == MeltQuoteState.unpaid

    assert melt_quote.state != MeltQuoteState.paid, "melt quote should not be paid"
    await ledger.melt(proofs=send_proofs, quote=melt_quote.quote)

    melt_quote_post_payment = await ledger.get_melt_quote(melt_quote.quote)
    assert melt_quote_post_payment.state == MeltQuoteState.paid, (
        "melt quote should be paid"
    )
    assert melt_quote_post_payment.state == MeltQuoteState.paid


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_internal(wallet1: Wallet, ledger: Ledger):
    wallet_mint_quote = await wallet1.request_mint(128)
    await ledger.get_mint_quote(wallet_mint_quote.quote)
    mint_quote = await ledger.get_mint_quote(wallet_mint_quote.quote)

    assert mint_quote.state == MintQuoteState.paid, "mint quote should be paid"

    mint_quote = await wallet1.get_mint_quote(mint_quote.quote)
    assert mint_quote.state == MintQuoteState.paid, "mint quote should be paid"

    output_amounts = [128]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)
    assert wallet_mint_quote.privkey
    signature = nut20.sign_mint_quote(
        mint_quote.quote, outputs, wallet_mint_quote.privkey
    )
    await ledger.mint(outputs=outputs, quote_id=mint_quote.quote, signature=signature)

    await assert_err(
        ledger.mint(outputs=outputs, quote_id=mint_quote.quote),
        OutputsAlreadySignedError.detail,
    )

    mint_quote_after_payment = await ledger.get_mint_quote(mint_quote.quote)
    assert mint_quote_after_payment.issued, "mint quote should be issued"
    assert mint_quote_after_payment.issued


@pytest.mark.asyncio
@pytest.mark.skipif(is_fake, reason="only works with Regtest")
async def test_mint_external(wallet1: Wallet, ledger: Ledger):
    quote = await wallet1.request_mint(128)

    mint_quote = await ledger.get_mint_quote(quote.quote)
    assert mint_quote.state != MintQuoteState.paid, "mint quote already paid"
    assert mint_quote.state == MintQuoteState.unpaid

    mint_quote = await wallet1.get_mint_quote(quote.quote)
    assert mint_quote.state != MintQuoteState.paid, "mint quote should not be paid"

    await assert_err(
        wallet1.mint(128, quote_id=quote.quote),
        "quote not paid",
    )

    await pay_if_regtest(quote.request)

    mint_quote = await ledger.get_mint_quote(quote.quote)
    assert mint_quote.state == MintQuoteState.paid, "mint quote should be paid"
    assert mint_quote.state == MintQuoteState.paid

    output_amounts = [128]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)
    assert quote.privkey
    signature = nut20.sign_mint_quote(quote.quote, outputs, quote.privkey)
    await ledger.mint(outputs=outputs, quote_id=quote.quote, signature=signature)

    mint_quote_after_payment = await ledger.get_mint_quote(quote.quote)
    assert mint_quote_after_payment.issued, "mint quote should be issued"


@pytest.mark.asyncio
async def test_split(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(64, quote_id=mint_quote.quote)

    keep_proofs, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 10)
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(len(send_proofs))
    outputs, rs = wallet1._construct_outputs(
        [p.amount for p in send_proofs], secrets, rs
    )

    promises = await ledger.swap(proofs=send_proofs, outputs=outputs)
    assert len(promises) == len(outputs)
    assert [p.amount for p in promises] == [p.amount for p in outputs]


@pytest.mark.asyncio
async def test_swap_rejects_unissued_proof_above_keyset_balance(ledger: Ledger):
    proof = _unissued_proof(ledger, 8, "unissued-swap-proof")
    output = _output(ledger, 8, "unissued-swap-output")

    with pytest.raises(
        TransactionError, match="keyset balance is insufficient for redemption"
    ):
        await ledger.swap(proofs=[proof], outputs=[output])

    balance, _ = await ledger.crud.get_balance(ledger.keyset, ledger.db)
    assert balance.amount == 0
    assert not await ledger.crud.get_proofs_pending(Ys=[proof.Y], db=ledger.db)
    assert not await ledger.crud.get_proofs_used(Ys=[proof.Y], db=ledger.db)
    assert await ledger.crud.get_blind_signature(b_=output.B_, db=ledger.db) is None


@pytest.mark.asyncio
async def test_melt_rejects_unissued_proof_above_keyset_balance(ledger: Ledger):
    amount = 8
    proof = _unissued_proof(ledger, amount, "unissued-melt-proof")
    mint_quote = await ledger.mint_quote(
        PostMintQuoteRequest(amount=amount, unit="sat")
    )
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )

    with pytest.raises(
        TransactionError, match="keyset balance is insufficient for redemption"
    ):
        await ledger.melt(proofs=[proof], quote=melt_quote.quote)

    balance, _ = await ledger.crud.get_balance(ledger.keyset, ledger.db)
    stored_quote = await ledger.get_melt_quote(melt_quote.quote)
    assert balance.amount == 0
    assert stored_quote.unpaid
    assert not await ledger.crud.get_proofs_pending(Ys=[proof.Y], db=ledger.db)
    assert not await ledger.crud.get_proofs_used(Ys=[proof.Y], db=ledger.db)


@pytest.mark.asyncio
async def test_keyset_redemption_reserves_exact_balance_and_rolls_back_groups(
    ledger: Ledger,
):
    amount = 8
    exact_proof = _unissued_proof(ledger, amount, "exact-keyset-balance-proof")
    await ledger.crud.bump_keyset_balance(
        db=ledger.db, keyset=ledger.keyset, amount=amount
    )

    await ledger.db_write._verify_spent_proofs_and_set_pending(
        [exact_proof], keysets=ledger.keysets
    )
    balance, _ = await ledger.crud.get_balance(ledger.keyset, ledger.db)
    assert balance.amount == 0
    assert await ledger.crud.get_proofs_pending(Ys=[exact_proof.Y], db=ledger.db)

    await ledger.db_write.finalize_pending_proofs([exact_proof], keysets=ledger.keysets)
    balance, _ = await ledger.crud.get_balance(ledger.keyset, ledger.db)
    assert balance.amount == 0
    assert not await ledger.crud.get_proofs_pending(Ys=[exact_proof.Y], db=ledger.db)
    assert await ledger.crud.get_proofs_used(Ys=[exact_proof.Y], db=ledger.db)

    await ledger.crud.bump_keyset_balance(
        db=ledger.db, keyset=ledger.keyset, amount=amount
    )

    proofs = [
        _unissued_proof(ledger, amount, "grouped-keyset-balance-proof-1"),
        _unissued_proof(ledger, amount, "grouped-keyset-balance-proof-2"),
    ]
    with pytest.raises(
        TransactionError, match="keyset balance is insufficient for redemption"
    ):
        await ledger.db_write._verify_spent_proofs_and_set_pending(
            proofs, keysets=ledger.keysets
        )

    balance, _ = await ledger.crud.get_balance(ledger.keyset, ledger.db)
    assert balance.amount == amount
    assert not await ledger.crud.get_proofs_pending(
        Ys=[proof.Y for proof in proofs], db=ledger.db
    )
    with pytest.raises(ValueError, match="debit amount must be positive"):
        await ledger.crud.try_debit_keyset_balance(
            db=ledger.db, keyset=ledger.keyset, amount=0
        )


@pytest.mark.asyncio
async def test_verify_inputs_rejects_double_spent_proofs(
    wallet1: Wallet, ledger: Ledger
):
    """After a swap, inputs are spent in the DB; _verify_inputs must reject re-use."""
    mint_quote = await wallet1.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(64, quote_id=mint_quote.quote)

    _, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 10, set_reserved=False)
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(len(send_proofs))
    outputs, rs = wallet1._construct_outputs(
        [p.amount for p in send_proofs], secrets, rs
    )
    await ledger.swap(proofs=send_proofs, outputs=outputs)

    with pytest.raises(ProofsAlreadySpentError):
        await ledger._verify_inputs(send_proofs)


@pytest.mark.asyncio
async def test_split_with_no_outputs(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(64, quote_id=mint_quote.quote)
    _, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 10, set_reserved=False)
    await assert_err(
        ledger.swap(proofs=send_proofs, outputs=[]),
        "no outputs provided",
    )


@pytest.mark.asyncio
async def test_split_with_input_less_than_outputs(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(64, quote_id=mint_quote.quote)

    keep_proofs, send_proofs = await wallet1.swap_to_send(
        wallet1.proofs, 10, set_reserved=False
    )

    too_many_proofs = send_proofs + send_proofs

    # generate more outputs than inputs
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(too_many_proofs)
    )
    outputs, rs = wallet1._construct_outputs(
        [p.amount for p in too_many_proofs], secrets, rs
    )

    # Raw Σinputs < Σoutputs is rejected in _verify_input_output_amounts before the
    # fee balance check (_verify_equation_balanced / "are not balanced").
    await assert_err(
        ledger.swap(proofs=send_proofs, outputs=outputs),
        "less than output amounts",
    )

    # make sure we can still spend our tokens
    keep_proofs, send_proofs = await wallet1.split(wallet1.proofs, 10)


@pytest.mark.asyncio
async def test_split_with_input_more_than_outputs(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(128, quote_id=mint_quote.quote)

    inputs = wallet1.proofs

    # less outputs than inputs
    output_amounts = [8]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    await assert_err(
        ledger.swap(proofs=inputs, outputs=outputs),
        "are not balanced",
    )

    # make sure we can still spend our tokens
    keep_proofs, send_proofs = await wallet1.split(inputs, 10)


@pytest.mark.asyncio
async def test_split_twice_with_same_outputs(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(128, split=[64, 64], quote_id=mint_quote.quote)
    inputs1 = wallet1.proofs[:1]
    inputs2 = wallet1.proofs[1:]

    assert inputs1[0].amount == 64
    assert inputs2[0].amount == 64

    output_amounts = [64]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    await ledger.swap(proofs=inputs1, outputs=outputs)

    # try to spend other proofs with the same outputs again
    await assert_err(
        ledger.swap(proofs=inputs2, outputs=outputs),
        OutputsAlreadySignedError.detail,
    )

    # try to spend inputs2 again with new outputs
    output_amounts = [64]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    await ledger.swap(proofs=inputs2, outputs=outputs)


@pytest.mark.asyncio
async def test_mint_with_same_outputs_twice(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote.request)
    output_amounts = [128]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)
    assert mint_quote.privkey
    signature = nut20.sign_mint_quote(mint_quote.quote, outputs, mint_quote.privkey)
    await ledger.mint(outputs=outputs, quote_id=mint_quote.quote, signature=signature)

    # now try to mint with the same outputs again
    mint_quote_2 = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote_2.request)

    assert mint_quote_2.privkey
    signature = nut20.sign_mint_quote(mint_quote_2.quote, outputs, mint_quote_2.privkey)
    await assert_err(
        ledger.mint(outputs=outputs, quote_id=mint_quote_2.quote, signature=signature),
        OutputsAlreadySignedError.detail,
    )


@pytest.mark.asyncio
async def test_melt_with_same_outputs_twice(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(130)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(130, quote_id=mint_quote.quote)

    output_amounts = [128]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    # we use the outputs once for minting
    mint_quote_2 = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote_2.request)
    assert mint_quote_2.privkey
    signature = nut20.sign_mint_quote(mint_quote_2.quote, outputs, mint_quote_2.privkey)
    await ledger.mint(outputs=outputs, quote_id=mint_quote_2.quote, signature=signature)

    # use the same outputs for melting
    mint_quote = await ledger.mint_quote(PostMintQuoteRequest(unit="sat", amount=128))
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(unit="sat", request=mint_quote.request)
    )
    await assert_err(
        ledger.melt(proofs=wallet1.proofs, quote=melt_quote.quote, outputs=outputs),
        OutputsAlreadySignedError.detail,
    )


@pytest.mark.asyncio
async def test_melt_with_less_inputs_than_invoice(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(32)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(32, quote_id=mint_quote.quote)

    # outputs for fee return
    output_amounts = [1, 1, 1, 1]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    # create a mint quote to pay
    mint_quote = await ledger.mint_quote(PostMintQuoteRequest(unit="sat", amount=128))
    # prepare melt quote
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(unit="sat", request=mint_quote.request)
    )

    assert melt_quote.amount + melt_quote.fee_reserve > sum_proofs(wallet1.proofs)

    # try to pay with not enough inputs
    await assert_err(
        ledger.melt(proofs=wallet1.proofs, quote=melt_quote.quote, outputs=outputs),
        "not enough inputs provided for melt",
    )


@pytest.mark.asyncio
async def test_melt_with_more_inputs_than_invoice(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(130)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(130, split=[64, 64, 2], quote_id=mint_quote.quote)

    # outputs for fee return
    output_amounts = [1, 1, 1, 1]
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    # create a mint quote to pay
    mint_quote = await ledger.mint_quote(PostMintQuoteRequest(unit="sat", amount=128))
    # prepare melt quote
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(unit="sat", request=mint_quote.request)
    )
    # fees are 0 because it's internal
    assert melt_quote.fee_reserve == 0

    # make sure we have more inputs than the melt quote needs
    assert sum_proofs(wallet1.proofs) >= melt_quote.amount + melt_quote.fee_reserve
    melt_resp = await ledger.melt(
        proofs=wallet1.proofs, quote=melt_quote.quote, outputs=outputs
    )
    # we get 2 sats back because we overpaid
    assert melt_resp.change
    assert sum([o.amount for o in melt_resp.change]) == 2


@pytest.mark.asyncio
async def test_check_proof_state(wallet1: Wallet, ledger: Ledger):
    mint_quote = await wallet1.request_mint(64)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(64, quote_id=mint_quote.quote)

    keep_proofs, send_proofs = await wallet1.swap_to_send(wallet1.proofs, 10)

    proof_states = await ledger.db_read.get_proofs_states(Ys=[p.Y for p in send_proofs])
    assert all([p.state.value == "UNSPENT" for p in proof_states])


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_melt_preserves_change_signatures_order_integration(
    wallet1: Wallet, ledger: Ledger
):
    # mint enough to pay invoice
    mint_quote = await wallet1.request_mint(128)
    await pay_if_regtest(mint_quote.request)
    await wallet1.mint(128, quote_id=mint_quote.quote)
    assert wallet1.balance >= 64

    invoice_payment_request = get_fake_invoice(64)

    # wallet asks for quote
    _ = await wallet1.melt_quote(invoice_payment_request)

    # Force the fee_reserve in the DB to be larger so we get multiple change outputs
    # Let's say overpaid_fee = 7 -> [4, 2, 1]
    total_amount = 64 + 7
    _, send_proofs = await wallet1.swap_to_send(wallet1.proofs, total_amount)

    melt_quote_internal = await ledger.melt_quote(
        PostMeltQuoteRequest(request=invoice_payment_request, unit="sat")
    )
    # forcefully update the fee_reserve and amount to allow 7 sat overpayment
    await ledger.db.execute(
        f"UPDATE {ledger.db.table_with_schema('melt_quotes')} SET fee_reserve = 7 WHERE quote = '{melt_quote_internal.quote}'"
    )
    melt_quote_internal.fee_reserve = 7

    # prepare outputs for change
    output_amounts = [1, 2, 4, 8]  # Provide change outputs
    secrets, rs, derivation_paths = await wallet1.generate_n_secrets(
        len(output_amounts)
    )
    outputs, rs = wallet1._construct_outputs(output_amounts, secrets, rs)

    # We force pending state by tricking fakewallet
    settings.fakewallet_pay_invoice_state = PaymentResult.PENDING.name
    settings.fakewallet_payment_state = PaymentStatusResult.PENDING.name
    settings.fakewallet_payment_state_exception = False

    # Call melt with outputs
    melt_response = await ledger.melt(
        proofs=send_proofs, quote=melt_quote_internal.quote, outputs=outputs
    )
    assert melt_response.state == MeltQuoteState.pending.value

    # Now fake that payment settled
    settings.fakewallet_payment_state = PaymentStatusResult.SETTLED.name

    # get_melt_quote will now settle the payment and generate the change
    quote_post = await ledger.get_melt_quote(melt_quote_internal.quote)
    assert quote_post.state == MeltQuoteState.paid
    assert quote_post.change is not None
    assert len(quote_post.change) == 3  # 7 splits into [4, 2, 1]

    # Verify the order of change corresponds strictly to the B_ order of outputs
    # To do this, we can unblind them sequentially and see if the amounts match the expected amounts
    # If they were out of order, the wallet mapping would assign the wrong amount or fail unblinding
    change_proofs = await wallet1._construct_proofs(
        quote_post.change,
        secrets[: len(quote_post.change)],
        rs[: len(quote_post.change)],
        derivation_paths[: len(quote_post.change)],
    )

    # The returned change proofs must have the exact same amounts as our outputs IN ORDER
    # The mint assigns amounts from largest to smallest, so [4, 2, 1]
    expected_amounts = [4, 2, 1]
    for i, proof in enumerate(change_proofs):
        assert proof.amount == expected_amounts[i]


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_output_key_consistency(ledger: Ledger):
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    output = _output(ledger, 8, "output-key-consistency")
    upper = output.model_copy(update={"B_": output.B_.upper()})

    promises = await ledger.mint(outputs=[upper], quote_id=quote.quote)
    assert len(promises) == 1
    stored = await ledger.db.fetchone(
        "SELECT b_ FROM promises WHERE mint_quote = :quote", {"quote": quote.quote}
    )
    assert stored is not None and stored["b_"] == output.B_

    _, restored_lower = await ledger.restore([output])
    _, restored_upper = await ledger.restore([upper])
    assert [s.C_ for s in restored_lower] == [promises[0].C_]
    assert [s.C_ for s in restored_upper] == [promises[0].C_]

    duplicate_quote = await ledger.mint_quote(
        PostMintQuoteRequest(amount=16, unit="sat")
    )
    duplicate = _output(ledger, 8, "output-key-duplicate")
    with pytest.raises(TransactionDuplicateOutputsError):
        await ledger.mint(
            outputs=[
                duplicate,
                duplicate.model_copy(update={"B_": duplicate.B_.upper()}),
            ],
            quote_id=duplicate_quote.quote,
        )

    legacy = _output(ledger, 8, "output-key-legacy")
    legacy_mixed = "".join(
        ch.upper() if index % 2 else ch for index, ch in enumerate(legacy.B_)
    )
    await ledger.crud.store_blinded_message(
        db=ledger.db, amount=8, b_=legacy_mixed, id=legacy.id
    )
    legacy_quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    with pytest.raises(OutputsArePendingError):
        await ledger.mint(outputs=[legacy], quote_id=legacy_quote.quote)


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_melt_output_key_consistency(ledger: Ledger):
    await ledger.crud.bump_keyset_balance(
        db=ledger.db, keyset=ledger.keyset, amount=128
    )
    quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=get_fake_invoice(64), unit="sat")
    )
    output = _output(ledger, 0, "melt-output-key-consistency")
    upper = output.model_copy(update={"B_": output.B_.upper()})
    proof = _unissued_proof(ledger, 128, "melt-output-key-input")

    response = await ledger.melt(proofs=[proof], quote=quote.quote, outputs=[upper])
    assert response.state == MeltQuoteState.paid.value
    assert response.change
    assert (await ledger.get_melt_quote(quote.quote)).state == MeltQuoteState.paid
    states = await ledger.db_read.get_proofs_states([proof.Y])
    assert states[0].spent and not states[0].pending
    _, restored = await ledger.restore([output])
    assert [s.C_ for s in restored] == [response.change[0].C_]


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_melt_change_output_key_compatibility(ledger: Ledger):
    mint_quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    melt_quote = await ledger.melt_quote(
        PostMeltQuoteRequest(request=mint_quote.request, unit="sat")
    )
    output = _output(ledger, 1, "melt-output-key-legacy")
    upper = output.model_copy(update={"B_": output.B_.upper()})
    await ledger.crud.store_blinded_message(
        db=ledger.db,
        amount=1,
        b_=upper.B_,
        id=upper.id,
        melt_id=melt_quote.quote,
    )
    stored_outputs = await ledger.crud.get_blinded_messages_melt_id(
        db=ledger.db, melt_id=melt_quote.quote, signed=False
    )

    change = await ledger._generate_change_promises(
        fee_provided=8,
        fee_paid=0,
        outputs=stored_outputs,
        melt_id=melt_quote.quote,
    )
    assert len(change) == 1
    _, restored_lower = await ledger.restore([output])
    _, restored_upper = await ledger.restore([upper])
    assert [s.C_ for s in restored_lower] == [change[0].C_]
    assert [s.C_ for s in restored_upper] == [change[0].C_]


@pytest.mark.parametrize(
    "error_class, code",
    [
        (MintingDisabledError, 20003),
        (QuotePendingError, 20005),
        (InvoiceAlreadyPaidError, 20006),
        (QuoteExpiredError, 20007),
    ],
)
def test_quote_lifecycle_error_codes(error_class, code):
    assert error_class.code == code
    assert error_class().code == code


@pytest.mark.asyncio
async def test_mint_quote_disabled_raises_minting_disabled(ledger: Ledger, monkeypatch):
    monkeypatch.setattr(settings, "mint_bolt11_disable_mint", True)

    with pytest.raises(MintingDisabledError) as exc_info:
        await ledger.mint_quote(PostMintQuoteRequest(unit="sat", amount=128))
    assert exc_info.value.code == 20003


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_pending_quote_raises_quote_pending(wallet1: Wallet, ledger: Ledger):
    wallet_mint_quote = await wallet1.request_mint(128)
    mint_quote = await ledger.get_mint_quote(wallet_mint_quote.quote)
    assert mint_quote.state == MintQuoteState.paid

    secrets, rs, _ = await wallet1.generate_n_secrets(1)
    outputs, rs = wallet1._construct_outputs([128], secrets, rs)

    await ledger.db_write._set_mint_quote_pending(mint_quote.quote)
    try:
        with pytest.raises(QuotePendingError) as exc_info:
            await ledger.mint(outputs=outputs, quote_id=mint_quote.quote)
        assert exc_info.value.code == 20005
    finally:
        await ledger.db_write._unset_mint_quote_pending(
            mint_quote.quote, MintQuoteState.paid
        )


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_finalization_failure_rolls_back(ledger: Ledger, monkeypatch):
    """A failure or cancellation during mint finalization rolls back outputs and accounting."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    submitted_states = []
    original_submit = ledger.events.submit

    async def record_submit(event):
        if getattr(event, "quote", None) == quote.quote:
            submitted_states.append(event.state)
        await original_submit(event)

    update_mint_quote = ledger.crud.update_mint_quote

    async def fail_after_issued_write(*, quote, db, conn=None):
        await update_mint_quote(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            raise RuntimeError("failed to finalize mint quote")

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.crud, "update_mint_quote", fail_after_issued_write)
        with pytest.raises(RuntimeError, match="failed to finalize mint quote"):
            await ledger.mint(outputs=outputs, quote_id=quote.quote)

    assert MintQuoteState.issued not in submitted_states
    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid

    async def cancel_after_issued_write(*, quote, db, conn=None):
        await update_mint_quote(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            raise asyncio.CancelledError()

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "update_mint_quote", cancel_after_issued_write)
        with pytest.raises(asyncio.CancelledError):
            await ledger.mint(outputs=outputs, quote_id=quote.quote)

    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)

    assert len(promises) == len(outputs)
    assert submitted_states == [MintQuoteState.issued]
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 8
    with pytest.raises(QuoteAlreadyIssuedError):
        await ledger.mint(
            outputs=make_outputs(ledger, 8, Unit.sat)[0], quote_id=quote.quote
        )


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
@pytest.mark.parametrize("commit_error", [RuntimeError, asyncio.CancelledError])
async def test_mint_lost_commit_ack_recovers_issued_result(
    ledger: Ledger, monkeypatch, commit_error
):
    """If the issuance commit succeeds before a connection error, mint returns the committed signatures."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    submitted_states = []
    recovery_lock_tables = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    dropped_once = False

    async def record_submit(event):
        if getattr(event, "quote", None) == quote.quote:
            submitted_states.append(event.state)
        await original_submit(event)

    @asynccontextmanager
    async def drop_after_locked_commit(conn=None, locks=None):
        nonlocal dropped_once
        if dropped_once and conn is None:
            recovery_lock_tables.append([lock.table for lock in (locks or ())])
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn
        if conn is None and locks and not dropped_once:
            dropped_once = True
            assert await ledger.crud.flush_keyset_accounting(db=ledger.db) > 0
            raise commit_error("lost commit acknowledgement")

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", drop_after_locked_commit)
        if commit_error is asyncio.CancelledError:
            with pytest.raises(asyncio.CancelledError):
                await ledger.mint(outputs=outputs, quote_id=quote.quote)
        else:
            promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)
            assert promises == (await ledger.restore(outputs))[1]

    assert dropped_once
    assert ["mint_quotes"] in recovery_lock_tables
    assert submitted_states == [MintQuoteState.issued]
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.issued
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 8


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_failed_commit_rolls_back(ledger: Ledger, monkeypatch):
    """If transaction exit fails and rolls back, mint surfaces the error and leaves the quote retryable."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    submitted_states = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    failed_once = False

    async def record_submit(event):
        if getattr(event, "quote", None) == quote.quote:
            submitted_states.append(event.state)
        await original_submit(event)

    @asynccontextmanager
    async def fail_during_commit(conn=None, locks=None):
        nonlocal failed_once
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn
            if conn is None and locks and not failed_once:
                failed_once = True
                raise RuntimeError("commit failed")

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", fail_during_commit)
        with pytest.raises(RuntimeError, match="commit failed"):
            await ledger.mint(outputs=outputs, quote_id=quote.quote)

    assert failed_once
    assert submitted_states == []
    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)

    assert len(promises) == len(outputs)
    assert submitted_states == [MintQuoteState.issued]
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.issued
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 8


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_commit_cancellation_delivers_issued_event(
    ledger: Ledger, monkeypatch
):
    """Task cancellation before commit rolls back, while cancellation during commit still delivers ISSUED."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    submitted_states = []
    original_submit = ledger.events.submit
    original_update_mint_quote = ledger.crud.update_mint_quote
    original_get_connection = ledger.db.get_connection

    async def record_submit(event):
        if getattr(event, "quote", None) == quote.quote:
            submitted_states.append(event.state)
        await original_submit(event)

    pre_commit_ready = asyncio.Event()
    pre_commit_wait = asyncio.Event()

    async def pause_before_commit(*, quote, db, conn=None):
        await original_update_mint_quote(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            pre_commit_ready.set()
            await pre_commit_wait.wait()

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.crud, "update_mint_quote", pause_before_commit)
        early_task = asyncio.create_task(
            ledger.mint(outputs=outputs, quote_id=quote.quote)
        )
        await asyncio.wait_for(pre_commit_ready.wait(), timeout=5)
        early_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await early_task

    assert submitted_states == []
    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before

    commit_done = asyncio.Event()
    release_close = asyncio.Event()
    paused_once = False

    @asynccontextmanager
    async def pause_after_commit(conn=None, locks=None):
        nonlocal paused_once
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn
        if conn is None and locks and not paused_once:
            paused_once = True
            commit_done.set()
            await release_close.wait()

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", pause_after_commit)
        commit_task = asyncio.create_task(
            ledger.mint(outputs=outputs, quote_id=quote.quote)
        )
        await asyncio.wait_for(commit_done.wait(), timeout=5)
        commit_task.cancel()
        await asyncio.sleep(0)
        release_close.set()
        with pytest.raises(asyncio.CancelledError):
            await commit_task

    assert submitted_states == [MintQuoteState.issued]
    _, signatures = await ledger.restore(outputs)
    assert len(signatures) == len(outputs)
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.issued
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 8


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_commit_recovery_verifies_quote_output_association(
    ledger: Ledger, monkeypatch
):
    """Recovery does not treat another quote's matching outputs as a committed issuance for the failed quote."""
    q1 = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    q2 = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(q1.quote)).state == MintQuoteState.paid
    assert (await ledger.get_mint_quote(q2.quote)).state == MintQuoteState.paid
    outputs_a, _ = make_outputs(ledger, 8, Unit.sat)
    outputs_b, _ = make_outputs(ledger, 8, Unit.sat)
    q1_events = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    intercepted = False

    async def record_submit(event):
        if getattr(event, "quote", None) == q1.quote:
            q1_events.append(event.state)
        await original_submit(event)

    @asynccontextmanager
    async def rollback_then_interleave(conn=None, locks=None):
        nonlocal intercepted
        if conn is None and locks and not intercepted:
            intercepted = True
            try:
                async with original_get_connection(conn, locks=locks) as active_conn:
                    yield active_conn
                    raise RuntimeError("rolled back at commit")
            except RuntimeError:
                await ledger.mint(outputs=outputs_b, quote_id=q1.quote)
                await ledger.mint(outputs=outputs_a, quote_id=q2.quote)
                raise
            return
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", rollback_then_interleave)
        with pytest.raises(RuntimeError, match="rolled back at commit"):
            await ledger.mint(outputs=outputs_a, quote_id=q1.quote)

    assert q1_events == [MintQuoteState.issued]


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_concurrent_duplicate_outputs_raises_protocol_error(
    ledger: Ledger, monkeypatch
):
    """Concurrent multi-output mints sharing blinded outputs in opposite orders store keys deterministically and fail cleanly."""
    q1 = await ledger.mint_quote(PostMintQuoteRequest(amount=12, unit="sat"))
    q2 = await ledger.mint_quote(PostMintQuoteRequest(amount=12, unit="sat"))
    assert (await ledger.get_mint_quote(q1.quote)).state == MintQuoteState.paid
    assert (await ledger.get_mint_quote(q2.quote)).state == MintQuoteState.paid
    out_8 = _output(ledger, 8, "concurrent-dup-8")
    out_4 = _output(ledger, 4, "concurrent-dup-4")
    outputs_forward = [out_8, out_4] if out_8.B_ > out_4.B_ else [out_4, out_8]
    outputs_reverse = list(reversed(outputs_forward))
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    inserted_by_quote: dict[str, list[tuple[str, int]]] = {}
    original_store = ledger.crud.store_blinded_message

    async def record_store(*, mint_id=None, b_="", order_index=0, **kwargs):
        if mint_id in {q1.quote, q2.quote}:
            inserted_by_quote.setdefault(mint_id, []).append((b_, order_index))
        return await original_store(
            mint_id=mint_id, b_=b_, order_index=order_index, **kwargs
        )

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "store_blinded_message", record_store)
        r1, r2 = await asyncio.gather(
            ledger.mint(outputs=outputs_forward, quote_id=q1.quote),
            ledger.mint(outputs=outputs_reverse, quote_id=q2.quote),
            return_exceptions=True,
        )

    results = [r1, r2]
    successes = [r for r in results if not isinstance(r, BaseException)]
    errors = [r for r in results if isinstance(r, BaseException)]

    assert len(successes) == 1
    assert len(errors) == 1
    assert isinstance(errors[0], OutputsAlreadySignedError)
    if not isinstance(r1, BaseException):
        winner_quote, winner_outputs, winner_promises = q1.quote, outputs_forward, r1
    else:
        assert not isinstance(r2, BaseException)
        winner_quote, winner_outputs, winner_promises = q2.quote, outputs_reverse, r2

    assert [p.amount for p in winner_promises] == [o.amount for o in winner_outputs]
    winner_inserts = inserted_by_quote[winner_quote]
    assert [b_ for b_, _ in winner_inserts] == sorted(o.B_ for o in winner_outputs)
    stored_rows = await ledger.db.fetchall(
        f"SELECT order_index, b_ FROM {ledger.db.table_with_schema('promises')} "
        "WHERE mint_quote = :quote ORDER BY order_index",
        {"quote": winner_quote},
    )
    assert [(row["order_index"], row["b_"]) for row in stored_rows] == list(
        enumerate(o.B_ for o in winner_outputs)
    )
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before + 12
    states = {
        (await ledger.get_mint_quote(q1.quote)).state,
        (await ledger.get_mint_quote(q2.quote)).state,
    }
    assert states == {MintQuoteState.issued, MintQuoteState.paid}


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_cancellation_handoff_shield_and_error_context(
    ledger: Ledger, monkeypatch
):
    """Pending cancellation before commit rolls back without busy-waiting, and commit errors preserve cancellation."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )
    original_update = ledger.crud.update_mint_quote
    original_get_connection = ledger.db.get_connection

    # 1. Worker becomes runnable ahead of parent right as cancellation is requested.
    final_write_ready = asyncio.Event()
    final_write_gate: asyncio.Future[None] = asyncio.get_running_loop().create_future()

    async def gate_final_write(*, quote, db, conn=None):
        await original_update(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            final_write_ready.set()
            await final_write_gate

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "update_mint_quote", gate_final_write)
        mint_task = asyncio.create_task(
            ledger.mint(outputs=outputs, quote_id=quote.quote)
        )
        await asyncio.wait_for(final_write_ready.wait(), timeout=5)
        final_write_gate.set_result(None)
        mint_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await mint_task

    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    _, signatures = await ledger.restore(outputs)
    assert signatures == []
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before

    # 2. AnyIO scope cancellation during delayed rollback cleanup does not busy-wait.
    anyio_ready = asyncio.Event()
    shield_calls = 0
    real_shield = asyncio.shield

    def counting_shield(arg):
        nonlocal shield_calls
        if anyio_ready.is_set():
            shield_calls += 1
        return real_shield(arg)

    @asynccontextmanager
    async def slow_rollback_connection(conn=None, locks=None):
        try:
            async with original_get_connection(conn, locks=locks) as active_conn:
                yield active_conn
        finally:
            if conn is None and locks:
                await asyncio.sleep(0.03)

    async def pause_for_anyio(*, quote, db, conn=None):
        await original_update(quote=quote, db=db, conn=conn)
        if quote.state == MintQuoteState.issued:
            anyio_ready.set()
            await asyncio.sleep(5)

    with monkeypatch.context() as m:
        m.setattr(asyncio, "shield", counting_shield)
        m.setattr(ledger.db, "get_connection", slow_rollback_connection)
        m.setattr(ledger.crud, "update_mint_quote", pause_for_anyio)
        with anyio.CancelScope() as scope:

            async def cancel_scope_soon():
                await asyncio.wait_for(anyio_ready.wait(), timeout=5)
                scope.cancel()

            canceller = asyncio.create_task(cancel_scope_soon())
            await ledger.mint(outputs=outputs, quote_id=quote.quote)
        await canceller

    assert scope.cancelled_caught
    assert shield_calls <= 4
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid

    # 3. Worker commit error after caller cancellation propagates CancelledError with error context.
    commit_entered = asyncio.Event()
    fail_now = asyncio.Event()
    seen_cancelled: list[asyncio.CancelledError] = []

    @asynccontextmanager
    async def fail_commit_after_cancel(conn=None, locks=None):
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn
            if conn is None and locks:
                commit_entered.set()
                await fail_now.wait()
                raise RuntimeError("commit socket closed")

    async def run_and_capture():
        try:
            return await ledger.mint(outputs=outputs, quote_id=quote.quote)
        except asyncio.CancelledError as exc:
            seen_cancelled.append(exc)
            raise

    with monkeypatch.context() as m:
        m.setattr(ledger.db, "get_connection", fail_commit_after_cancel)
        err_task = asyncio.create_task(run_and_capture())
        await asyncio.wait_for(commit_entered.wait(), timeout=5)
        err_task.cancel("caller-cancelled")
        await asyncio.sleep(0)
        fail_now.set()
        with pytest.raises(asyncio.CancelledError):
            await err_task

    assert len(seen_cancelled) == 1
    assert isinstance(seen_cancelled[0].__context__, RuntimeError)
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid

    # 4. A residual nonzero Task.cancelling() count from an earlier handled cancellation does not abort a new mint.
    current = asyncio.current_task()
    assert current is not None
    with monkeypatch.context() as m:
        m.setattr(current, "cancelling", lambda: 1, raising=False)
        promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)
    assert len(promises) == len(outputs)
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.issued


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_identical_retry_after_rollback(ledger: Ledger, monkeypatch):
    """An identical retry after commit rollback does not make the failed attempt emit a duplicate ISSUED event."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    events = []
    original_submit = ledger.events.submit
    original_get_connection = ledger.db.get_connection
    intercepted = False

    async def record_submit(event):
        if getattr(event, "quote", None) == quote.quote:
            events.append(event.state)
        await original_submit(event)

    @asynccontextmanager
    async def rollback_then_identical_retry(conn=None, locks=None):
        nonlocal intercepted
        if conn is None and locks and not intercepted:
            intercepted = True
            try:
                async with original_get_connection(conn, locks=locks) as active_conn:
                    yield active_conn
                    raise RuntimeError("first attempt rolled back")
            except RuntimeError:
                await ledger.mint(outputs=outputs, quote_id=quote.quote)
                raise
            return
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn

    with monkeypatch.context() as m:
        m.setattr(ledger.events, "submit", record_submit)
        m.setattr(ledger.db, "get_connection", rollback_then_identical_retry)
        with pytest.raises(RuntimeError, match="first attempt rolled back"):
            await ledger.mint(outputs=outputs, quote_id=quote.quote)

    assert events == [MintQuoteState.issued]


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_preserves_output_foreign_key_error(ledger: Ledger, monkeypatch):
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    store = ledger.crud.store_blinded_message

    async def store_with_missing_quote(**kwargs):
        kwargs["mint_id"] = "missing-quote"
        await store(**kwargs)

    monkeypatch.setattr(ledger.crud, "store_blinded_message", store_with_missing_quote)
    with pytest.raises(IntegrityError, match="(?i)foreign key"):
        await ledger.mint(outputs=outputs, quote_id=quote.quote)
    assert (await ledger.get_mint_quote(quote.quote)).paid
    assert await ledger.restore(outputs) == ([], [])


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_mint_transient_unique_output_conflict_raises_outputs_pending(
    ledger: Ledger, monkeypatch, backend
):
    """A confirmed promises.b_ unique violation raises OutputsArePendingError even if the competing row disappears."""

    class FakePgUniqueError(Exception):
        sqlstate = "23505"

    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )

    async def raise_transient_unique(**kwargs):
        orig = (
            Exception("UNIQUE constraint failed: promises.b_")
            if backend == "sqlite"
            else FakePgUniqueError("duplicate key value violates unique constraint")
        )
        raise IntegrityError("INSERT INTO promises ...", {}, orig)

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "store_blinded_message", raise_transient_unique)
        with pytest.raises(OutputsArePendingError) as exc_info:
            await ledger.mint(outputs=outputs, quote_id=quote.quote)
        assert exc_info.value.code == 11004

    assert (await ledger.get_mint_quote(quote.quote)).paid
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before
    assert await ledger.restore(outputs) == ([], [])


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_postgres_lock_conflict_state_read_failure_raises_database_busy(
    ledger: Ledger, monkeypatch
):
    """On PostgreSQL, if reading quote state after lock exhaustion fails, mint raises DatabaseBusyError."""
    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)

    @asynccontextmanager
    async def fail_lock_and_state_read(conn=None, locks=None):
        if locks:
            raise Exception(
                "failed to acquire database locks [mint_quotes] after 5s and 6 trials"
            )
        raise RuntimeError("database connection unavailable")
        yield  # pragma: no cover

    with monkeypatch.context() as m:
        m.setattr(ledger.db, "type", POSTGRES)
        m.setattr(ledger.db, "get_connection", fail_lock_and_state_read)
        with pytest.raises(DatabaseBusyError):
            await ledger._issue_mint_quotes([quote.quote], outputs)


@pytest.mark.asyncio
async def test_verify_outputs_not_stored_deduplicates_candidate_keys(
    ledger: Ledger, monkeypatch
):
    """Direct calls to _verify_outputs_not_stored pass deduplicated candidate keys to CRUD."""
    output = _output(ledger, 8, "dedup-candidate-keys")
    seen_candidates: list[list[str]] = []
    original_lookup = ledger.crud.get_outputs_for_blinded_keys

    async def record_lookup(*, candidate_bs, db, conn=None):
        seen_candidates.append(list(candidate_bs))
        return await original_lookup(candidate_bs=candidate_bs, db=db, conn=conn)

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "get_outputs_for_blinded_keys", record_lookup)
        await ledger._verify_outputs_not_stored(
            [output, output.model_copy(update={"B_": output.B_.upper()})]
        )

    assert len(seen_candidates) == 1
    assert len(seen_candidates[0]) == len(set(seen_candidates[0]))


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_output_lock_timeout_translates_to_outputs_pending(
    ledger: Ledger, monkeypatch
):
    """A PostgreSQL 55P03 lock timeout while inserting contended outputs translates to OutputsArePendingError."""

    class FakeLockTimeoutError(Exception):
        sqlstate = "55P03"

    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    balance_before, _ = await ledger.crud.get_balance(
        db=ledger.db, keyset=ledger.keyset
    )

    async def timeout_on_store(**kwargs):
        raise DBAPIError(
            "INSERT INTO promises ...",
            {},
            FakeLockTimeoutError("canceling statement due to lock timeout"),
        )

    with monkeypatch.context() as m:
        m.setattr(ledger.crud, "store_blinded_message", timeout_on_store)
        with pytest.raises(OutputsArePendingError) as exc_info:
            await ledger.mint(outputs=outputs, quote_id=quote.quote)
        assert exc_info.value.code == 11004

    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    assert (await ledger.crud.get_balance(db=ledger.db, keyset=ledger.keyset))[
        0
    ] == balance_before

    original_get_connection = ledger.db.get_connection
    timed_out_once = False

    @asynccontextmanager
    async def timeout_on_quote_lock(conn=None, locks=None):
        nonlocal timed_out_once
        if conn is None and locks and not timed_out_once:
            timed_out_once = True
            raise Exception(
                "failed to acquire database locks [mint_quotes] after 5s and 6 trials"
            )
        async with original_get_connection(conn, locks=locks) as active_conn:
            yield active_conn

    with monkeypatch.context() as m:
        m.setattr(ledger.db, "get_connection", timeout_on_quote_lock)
        expected = (
            QuotePendingError if ledger.db.type == POSTGRES else DatabaseBusyError
        )
        with pytest.raises(expected):
            await ledger.mint(outputs=outputs, quote_id=quote.quote)

    promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)
    assert len(promises) == len(outputs)


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_custom_ledger_crud_subclass_without_recovery_overrides_instantiates(
    ledger: Ledger, monkeypatch
):
    """A custom LedgerCrud implementing only the preexisting abstract methods remains instantiable and mints normally."""
    preexisting_abstract_methods = (
        "bump_keyset_balance",
        "bump_keyset_fees_paid",
        "delete_blinded_messages_melt_id",
        "get_all_melt_quotes_from_pending_proofs",
        "get_balance",
        "get_blind_signature",
        "get_blind_signature_for_point",
        "get_blind_signatures_melt_id",
        "get_blinded_messages_melt_id",
        "get_keyset",
        "get_last_balance_log_entry",
        "get_melt_quote",
        "get_melt_quote_by_request",
        "get_melt_quotes_by_checking_id",
        "get_melt_quotes_by_request",
        "get_mint_quote",
        "get_mint_quote_by_request",
        "get_outputs",
        "get_outputs_for_blinded_keys",
        "get_pending_proofs_for_quote",
        "get_proofs_pending",
        "get_proofs_used",
        "invalidate_proof",
        "set_proof_pending",
        "store_balance_log",
        "store_blinded_message",
        "store_keyset",
        "store_melt_quote",
        "store_mint_quote",
        "try_debit_keyset_balance",
        "unset_proof_pending",
        "update_blinded_message_signature",
        "update_keyset",
        "update_melt_blinded_message_signature",
        "update_melt_quote",
        "update_mint_quote",
    )
    namespace = {
        name: (lambda fn: lambda self, *a, **kw: fn(*a, **kw))(
            getattr(ledger.crud, name)
        )
        for name in preexisting_abstract_methods
    }
    CustomCrud = type("CustomCrud", (LedgerCrud,), namespace)
    adapter = CustomCrud()
    assert isinstance(adapter, LedgerCrud)

    quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
    assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
    outputs, _ = make_outputs(ledger, 8, Unit.sat)
    with monkeypatch.context() as m:
        m.setattr(ledger, "crud", adapter)
        m.setattr(ledger.db_write, "crud", adapter)
        promises = await ledger.mint(outputs=outputs, quote_id=quote.quote)
    assert len(promises) == len(outputs)


@pytest.mark.asyncio
@pytest.mark.skipif(is_regtest, reason="only works with FakeWallet")
async def test_mint_unpersisted_keyset_accounting_zero_rows_rolls_back(ledger: Ledger):
    """If an in-memory keyset has no persisted row for accounting, issuance raises and rolls back."""
    transient_keyset = await ledger.activate_keyset(
        derivation_path="m/0'/0'/99'", autosave=False
    )
    try:
        quote = await ledger.mint_quote(PostMintQuoteRequest(amount=8, unit="sat"))
        assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
        B_, _ = step1_alice("unpersisted-keyset-output")
        output = BlindedMessage(id=transient_keyset.id, amount=8, B_=B_.format().hex())
        with pytest.raises(TransactionError, match="keyset"):
            await ledger.mint(outputs=[output], quote_id=quote.quote)

        assert (await ledger.get_mint_quote(quote.quote)).state == MintQuoteState.paid
        _, restored = await ledger.restore([output])
        assert restored == []
    finally:
        ledger.keysets.pop(transient_keyset.id, None)


# TODO: test keeps running forever, needs to be fixed
# @pytest.mark.asyncio
# async def test_websocket_quote_updates(wallet1: Wallet, ledger: Ledger):
#     mint_quote = await wallet1.request_mint(64)
#     ws = websocket.create_connection(
#         f"ws://localhost:{SERVER_PORT}/v1/quote/{invoice.id}"
#     )
#     await asyncio.sleep(0.1)
#     await pay_if_regtest(mint_quote.request)
#     await wallet1.mint(64, quote_id=mint_quote.quote)
#     await asyncio.sleep(0.1)
#     data = str(ws.recv())
#     ws.close()
#     n_lines = len(data.split("\n"))
#     assert n_lines == 1
