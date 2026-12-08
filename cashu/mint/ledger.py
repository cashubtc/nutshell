import asyncio
import time
import traceback
import uuid
from contextvars import ContextVar
from typing import Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

import anyio
import anyio.lowlevel
import bolt11
from loguru import logger
from mnemonic import Mnemonic
from sqlalchemy.exc import IntegrityError

from ..core.base import (
    DLEQ,
    Amount,
    BlindedMessage,
    BlindedSignature,
    MeltQuote,
    MeltQuoteState,
    Method,
    MintKeyset,
    MintQuote,
    MintQuoteState,
    Proof,
    ProofSpentState,
    ProofState,
    Unit,
)
from ..core.crypto import b_dhke
from ..core.crypto.aes import AESCipher
from ..core.crypto.keys import (
    derive_bip39_pubkey,
    derive_pubkey,
    generate_uuid_v7,
)
from ..core.crypto.secp import PublicKey
from ..core.db import Connection, Database, LockOptions
from ..core.errors import (
    AmountMismatchError,
    BatchDuplicateQuotesError,
    CashuError,
    InvoiceAlreadyPaidError,
    LightningError,
    LightningPaymentFailedError,
    MintingDisabledError,
    NotAllowedError,
    OutputsArePendingError,
    QuoteAlreadyIssuedError,
    QuoteExpiredError,
    QuoteNotPaidError,
    QuotePendingError,
    QuoteSignatureInvalidError,
    TransactionAmountExceedsLimitError,
    TransactionError,
)
from ..core.helpers import sum_proofs
from ..core.models import (
    PostMeltQuoteRequest,
    PostMeltQuoteResponse,
    PostMintBatchRequest,
    PostMintQuoteCheckRequest,
    PostMintQuoteRequest,
)
from ..core.settings import settings
from ..core.split import amount_split
from ..lightning.base import (
    InvoiceResponse,
    LightningBackend,
    PaymentQuoteResponse,
    PaymentResponse,
    PaymentResult,
    PaymentStatus,
    PaymentStatusResult,
    StatusResponse,
)
from ..mint.crud import LedgerCrudSqlite
from .conditions import LedgerSpendingConditions
from .db.lease import maintain_melt_lease
from .db.locks import ProofLockOptions, mint_quotes_lock
from .db.read import DbReadHelper
from .db.write import DbWriteHelper
from .events.events import LedgerEventManager
from .features import LedgerFeatures
from .keysets import LedgerKeysets
from .tasks import LedgerTasks
from .verification import LedgerVerification
from .watchdog import LedgerWatchdog

_accounting_witness_var: ContextVar[Optional[List[str]]] = ContextVar(
    "_accounting_witness_var", default=None
)
_melt_signing_id_var: ContextVar[Optional[str]] = ContextVar(
    "_melt_signing_id_var", default=None
)


class _PendingOutputWrite(NamedTuple):
    order_index: int
    output: BlindedMessage
    keyset_id: str
    canonical_b: str


class _PendingSignatureWrite(NamedTuple):
    order_index: int
    canonical_b: str
    raw_b: str
    amount: int
    c_hex: str


class Ledger(
    LedgerVerification,
    LedgerSpendingConditions,
    LedgerTasks,
    LedgerFeatures,
    LedgerWatchdog,
    LedgerKeysets,
):
    backends: Mapping[Method, Mapping[Unit, LightningBackend]] = {}
    keysets: Dict[str, MintKeyset] = {}
    events = LedgerEventManager()
    db: Database
    db_read: DbReadHelper
    db_write: DbWriteHelper
    invoice_listener_tasks: List[asyncio.Task] = []
    watchdog_tasks: List[asyncio.Task] = []
    disable_melt: bool = False
    pubkey: PublicKey

    def __init__(
        self,
        *,
        db: Database,
        seed: Optional[str],
        derivation_path="",
        amounts: Optional[List[int]] = None,
        backends: Optional[Mapping[Method, Mapping[Unit, LightningBackend]]] = None,
        seed_decryption_key: Optional[str] = None,
        crud=LedgerCrudSqlite(),
    ) -> None:
        self.keysets: Dict[str, MintKeyset] = {}
        self.backends: Mapping[Method, Mapping[Unit, LightningBackend]] = {}
        self.events = LedgerEventManager()
        self.db_read: DbReadHelper
        self.locks: Dict[str, asyncio.Lock] = {}  # holds multiprocessing locks
        self.invoice_listener_tasks: List[asyncio.Task] = []
        self.watchdog_tasks: List[asyncio.Task] = []
        self.regular_tasks: List[asyncio.Task] = []
        self.melt_tasks: set[asyncio.Task] = set()

        if not seed and not settings.mint_mnemonic:
            raise Exception("seed not set")
        if settings.mint_mnemonic and not Mnemonic("english").check(
            settings.mint_mnemonic
        ):
            raise Exception("MINT_MNEMONIC is not a valid BIP-39 mnemonic.")

        # decrypt seed if seed_decryption_key is set
        try:
            self.seed = (
                AESCipher(seed_decryption_key).decrypt(seed)
                if seed_decryption_key and seed
                else seed
            )
        except Exception as e:
            raise Exception(
                f"Could not decrypt seed. Make sure that the seed is correct and the decryption key is set. {e}"
            )
        self.derivation_path = derivation_path

        self.db = db
        self.crud = crud

        if backends:
            self.backends = backends

        if amounts:
            self.amounts = amounts
        else:
            self.amounts = [2**n for n in range(settings.max_order)]

        # the pubkey stays derived from MINT_PRIVATE_KEY for as long as it is set
        if self.seed:
            self.pubkey = derive_pubkey(self.seed)
        elif settings.mint_mnemonic:
            self.pubkey = derive_bip39_pubkey(Mnemonic.to_seed(settings.mint_mnemonic))
        self.db_read = DbReadHelper(self.db, self.crud)
        self.db_write = DbWriteHelper(self.db, self.crud, self.events, self.db_read)

        LedgerWatchdog.__init__(self)

    # ------- STARTUP -------

    async def startup_ledger(self) -> None:
        # A starting worker must respect other workers' live execution leases.
        await self._startup_keysets()
        for unitbackends in self.backends.values():
            for backend in unitbackends.values():
                await backend.startup()
        await self._check_backends()
        self.start_keyset_accounting()
        self.regular_tasks.append(asyncio.create_task(self._run_regular_tasks()))
        self.invoice_listener_tasks = await self.dispatch_listeners()
        if settings.mint_watchdog_enabled:
            self.watchdog_tasks = await self.dispatch_watchdogs()

    async def _startup_keysets(self) -> None:
        if settings.mint_mnemonic:
            await self.init_mnemonic_keysets()
            return
        await self.init_keysets()
        for derivation_path in settings.mint_derivation_path_list:
            derivation_path = self.maybe_update_derivation_path(derivation_path)
            await self.activate_keyset(derivation_path=derivation_path)

    def start_keyset_accounting(self) -> None:
        self.regular_tasks.append(asyncio.create_task(self._run_keyset_accounting()))

    async def _run_keyset_accounting(self) -> None:
        while True:
            try:
                count = await self.crud.flush_keyset_accounting(
                    db=self.db, batch_size=settings.mint_keyset_accounting_batch_size
                )
                # Drain a backlog without waiting between full batches.
                if count == settings.mint_keyset_accounting_batch_size:
                    await asyncio.sleep(0)
                    continue
            except Exception:
                logger.exception("Keyset accounting aggregation failed")
            await asyncio.sleep(settings.mint_keyset_accounting_interval_seconds)

    async def _run_regular_tasks(self) -> None:
        """
        Runs periodic ledger maintenance tasks forever.
        This function intentionally loops forever and is designed to be scheduled as a Task.
        """
        logger.info("Starting ledger regular tasks loop")
        while True:
            try:
                await self._check_pending_proofs_and_melt_quotes()
                await asyncio.sleep(settings.mint_regular_tasks_interval_seconds)
            except Exception as e:
                logger.error(f"Ledger regular task failed: {e}")
                await asyncio.sleep(60)

    async def _check_backends(self) -> None:
        for method in self.backends:
            for unit in self.backends[method]:
                logger.info(
                    f"Using {self.backends[method][unit].__class__.__name__} backend for"
                    f" method: '{method.name}' and unit: '{unit.name}'"
                )
                try:
                    status = await self.backends[method][unit].status()
                except Exception as e:
                    logger.debug(
                        f"Backend status check failed: {traceback.format_exc()}"
                    )
                    status = StatusResponse(
                        error_message=f"{type(e).__name__}: {e}",
                        balance=Amount(unit, 0),
                    )
                if status.error_message:
                    logger.error(
                        "The backend for"
                        f" {self.backends[method][unit].__class__.__name__} isn't"
                        f" working properly: '{status.error_message}'"
                    )
                    exit(1)
                logger.info(f"Backend balance: {status.balance}")

        logger.info(f"Data dir: {settings.cashu_dir}")

    async def shutdown_ledger(self) -> None:
        logger.debug("Shutting down ledger background tasks")
        tasks = self.invoice_listener_tasks + self.watchdog_tasks + self.regular_tasks
        # Do not retain tasks from a previous application lifespan/event loop.
        self.invoice_listener_tasks.clear()
        self.watchdog_tasks.clear()
        self.regular_tasks.clear()
        for task in tasks:
            task.cancel()

        try:
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

            # Payment jobs must finish before their backend or database closes.
            # In particular, internal melts cannot be reconciled via Lightning.
            if self.melt_tasks:
                logger.debug("Waiting for in-flight melt payments")
                await asyncio.gather(*self.melt_tasks, return_exceptions=True)
                self.melt_tasks.clear()

            await self.events.cleanup()

            logger.debug("Shutting down backends")
            for unitbackends in self.backends.values():
                for backend in unitbackends.values():
                    try:
                        await backend.cleanup()
                    except Exception as exc:
                        logger.warning(
                            f"Error cleaning up {type(backend).__name__}: {exc}"
                        )
        finally:
            logger.debug("Disconnecting from database")
            await self.db.engine.dispose()

    async def _check_pending_proofs_and_melt_quotes(self):
        """Startup routine that checks all pending melt quotes and either invalidates
        their pending proofs for a successful melt or deletes them if the melt failed.
        """
        # get all pending melt quotes
        pending_melt_quotes = await self.crud.get_all_melt_quotes_from_pending_proofs(
            db=self.db
        )
        if not pending_melt_quotes:
            return
        logger.info(f"Checking {len(pending_melt_quotes)} pending melt quotes")
        for quote in pending_melt_quotes:
            try:
                quote = await self.get_melt_quote(quote_id=quote.quote)
                logger.info(f"Melt quote {quote.quote} state: {quote.state}")
            except Exception as exc:
                logger.error(f"Could not recover melt quote {quote.quote}: {exc}")

    # ------- ECASH -------

    async def _generate_change_promises(
        self,
        fee_provided: int,
        fee_paid: int,
        outputs: Optional[List[BlindedMessage]],
        melt_id: Optional[str] = None,
        keyset: Optional[MintKeyset] = None,
        conn: Optional[Connection] = None,
    ) -> List[BlindedSignature]:
        """Generates a set of new promises (blinded signatures) from a set of blank outputs
        (outputs with no or ignored amount) by looking at the difference between the Lightning
        fee reserve provided by the wallet and the actual Lightning fee paid by the mint.

        If there is a positive difference, produces maximum `n_return_outputs` new outputs
        with values close or equal to the fee difference. If the given number of `outputs` matches
        the equation defined in NUT-08, we can be sure to return the overpaid fee perfectly.
        Otherwise, a smaller amount will be returned.

        Args:
            input_amount (int): Amount of the proofs provided by the client.
            output_amount (int): Amount of the melt request to be paid.
            output_fee_paid (int): Actually paid melt network fees.
            outputs (Optional[List[BlindedMessage]]): Outputs to sign for returning the overpaid fees.

        Raises:
            Exception: Output validation failed.

        Returns:
            List[BlindedSignature]: Signatures on the outputs.
        """
        # we make sure that the fee is positive
        overpaid_fee = fee_provided - fee_paid

        if overpaid_fee <= 0 or outputs is None:
            if overpaid_fee < 0:
                logger.debug(
                    f"No change to return: backend fee {fee_paid} exceeds wallet's "
                    f"fee reserve {fee_provided} by {-overpaid_fee}."
                )
            if melt_id and outputs is not None:
                await self.crud.delete_blinded_messages_melt_id(
                    melt_id=melt_id, db=self.db, conn=conn
                )
            return []

        logger.debug(
            f"Lightning fee was: {fee_paid}. User provided: {fee_provided}. "
            f"Returning difference: {overpaid_fee}."
        )

        return_amounts = amount_split(overpaid_fee)

        # We return at most as many outputs as were provided or as many as are
        # required to pay back the overpaid fee.
        n_return_outputs = min(len(outputs), len(return_amounts))

        # we only need as many outputs as we have change to return
        outputs = outputs[:n_return_outputs]

        # we sort the return_amounts in descending order so we only
        # take the largest values in the next step
        return_amounts_sorted = sorted(return_amounts, reverse=True)
        # we need to imprint these amounts into the blanket outputs
        for i in range(len(outputs)):
            outputs[i].amount = return_amounts_sorted[i]  # type: ignore
        has_duplicates = (
            len({od.B_ for od in outputs}) != len(outputs)
            if melt_id is not None
            else not self._verify_no_duplicate_outputs(outputs)
        )
        if has_duplicates:
            raise TransactionError("duplicate promises.")

        if sum([b.amount for b in outputs]) > overpaid_fee:
            raise TransactionError("change outputs exceed overpaid fee.")

        async with self.db.get_connection(conn) as conn:
            token = _melt_signing_id_var.set(melt_id)
            try:
                return_promises = await self._sign_blinded_messages(outputs, conn)
            finally:
                _melt_signing_id_var.reset(token)
            # delete remaining unsigned blank outputs from db
            if melt_id:
                await self.crud.delete_blinded_messages_melt_id(
                    melt_id=melt_id, db=self.db, conn=conn
                )

        return return_promises

    async def _restore_melt_change_dleq(
        self,
        melt_quote: MeltQuote,
        conn: Optional[Connection] = None,
    ) -> None:
        if not melt_quote.change:
            return

        change_outputs = await self.crud.get_blinded_messages_melt_id(
            melt_id=melt_quote.quote,
            db=self.db,
            signed=True,
            conn=conn,
        )
        if len(change_outputs) != len(melt_quote.change):
            raise TransactionError("could not reconstruct melt change promises")
        for output, promise in zip(change_outputs, melt_quote.change):
            promise.dleq = self._generate_dleq(output, promise)

    async def _finalize_melt_paid(
        self,
        quote_id: str,
        *,
        fee_paid: Optional[int] = None,
        preimage: Optional[str] = None,
        lock_token: Optional[str] = None,
        expected_attempt: Optional[str] = None,
    ) -> MeltQuote:
        """Atomically issue change, spend proofs, and mark a melt quote paid.

        Finalization uses the current execution attempt and lease owner.
        """
        settled_proofs: List[Proof] = []

        async with self.db.get_connection(
            locks=[
                LockOptions(
                    table="melt_quotes",
                    select_statement="quote = :quote",
                    parameters={"quote": quote_id},
                )
            ],
        ) as conn:
            melt_quote = await self.crud.get_melt_quote(
                quote_id=quote_id,
                db=self.db,
                conn=conn,
            )
            if not melt_quote:
                raise TransactionError("Melt quote not found.")

            if not await self.db_write.can_finalize_melt_quote(
                melt_quote, expected_attempt, lock_token, conn
            ):
                return melt_quote

            await self._restore_melt_change_dleq(melt_quote, conn)
            settled_proofs = await self.crud.get_pending_proofs_for_quote(
                quote_id=quote_id,
                db=self.db,
                conn=conn,
            )

            # A concurrent worker already committed the complete transition.
            if melt_quote.paid and not settled_proofs:
                return melt_quote

            # Internal settlement marks the quote paid before this finalizer
            # consumes its proofs. All external finalizations compare-and-set
            # from PENDING.
            if not melt_quote.pending and not (melt_quote.paid and settled_proofs):
                raise TransactionError(
                    f"Cannot settle melt quote in state {melt_quote.state}."
                )
            if not settled_proofs:
                raise TransactionError("Pending melt quote has no pending proofs.")

            await self.db_write._lock_proofs(settled_proofs, conn)
            if fee_paid is not None:
                melt_quote.fee_paid = fee_paid
            if preimage:
                melt_quote.payment_preimage = preimage
            if not melt_quote.paid_time:
                melt_quote.paid_time = int(time.time())

            if melt_quote.change:
                raise TransactionError(
                    "Melt quote has signed change before finalization."
                )

            melt_outputs = await self.crud.get_blinded_messages_melt_id(
                melt_id=quote_id,
                db=self.db,
                signed=False,
                conn=conn,
            )
            if melt_outputs:
                fee_reserve_provided = (
                    sum_proofs(settled_proofs)
                    - melt_quote.amount
                    - self.get_fees_for_proofs(settled_proofs)
                )
                melt_quote.change = await self._generate_change_promises(
                    fee_provided=fee_reserve_provided,
                    fee_paid=melt_quote.fee_paid,
                    outputs=melt_outputs,
                    melt_id=quote_id,
                    keyset=self.keysets[melt_outputs[0].id],
                    conn=conn,
                )

            proofs_by_keyset: Dict[str, List[Proof]] = {}
            for proof in settled_proofs:
                proofs_by_keyset.setdefault(proof.id, []).append(proof)
            keyset_fees = {
                keyset_id: self.get_fees_for_proofs(keyset_proofs)
                for keyset_id, keyset_proofs in proofs_by_keyset.items()
            }

            await self.db_write.finalize_pending_proofs(
                proofs=settled_proofs,
                keysets=self.keysets,
                quote_id=quote_id,
                keyset_fees=keyset_fees,
                conn=conn,
                emit_events=False,
            )

            if not melt_quote.paid:
                melt_quote.state = MeltQuoteState.paid
            melt_quote.melt_lock = ""
            melt_quote.melt_lock_expires_at = 0
            await self.crud.update_melt_quote(
                quote=melt_quote,
                db=self.db,
                conn=conn,
            )

        for proof in settled_proofs:
            await self.events.submit(
                ProofState(
                    Y=proof.Y,
                    state=ProofSpentState.spent,
                    witness=proof.witness or None,
                )
            )
        await self.events.submit(melt_quote)
        return melt_quote

    async def _finalize_melt_failed(
        self,
        quote_id: str,
        expected_attempt: Optional[str] = None,
        lock_token: Optional[str] = None,
    ) -> MeltQuote:
        """Finalize the unpaid outcome for the selected melt attempt.

        A leased quote requires its current owner and attempt. Expiry alone
        does not establish failure; the status resolver checks send uncertainty.
        """
        released_proofs: List[Proof] = []

        async with self.db.get_connection(
            locks=[
                LockOptions(
                    table="melt_quotes",
                    select_statement="quote = :quote",
                    parameters={"quote": quote_id},
                )
            ],
        ) as conn:
            melt_quote = await self.crud.get_melt_quote(
                quote_id=quote_id,
                db=self.db,
                conn=conn,
            )
            if not melt_quote:
                raise TransactionError("Melt quote not found.")

            if not await self.db_write.can_finalize_melt_quote(
                melt_quote, expected_attempt, lock_token, conn
            ):
                return melt_quote

            # Return the existing paid result.
            if melt_quote.paid:
                await self._restore_melt_change_dleq(melt_quote, conn)
                return melt_quote
            if melt_quote.unpaid:
                return melt_quote
            if not melt_quote.pending:
                raise TransactionError(
                    f"Cannot fail melt quote in state {melt_quote.state}."
                )
            if melt_quote.change:
                raise TransactionError("Cannot fail a melt quote with issued change.")

            released_proofs = await self.crud.get_pending_proofs_for_quote(
                quote_id=quote_id,
                db=self.db,
                conn=conn,
            )
            if not released_proofs:
                raise TransactionError("Pending melt quote has no pending proofs.")

            await self.db_write._unset_proofs_pending(
                released_proofs,
                self.keysets,
                spent=False,
                conn=conn,
                emit_events=False,
            )
            await self.crud.delete_blinded_messages_melt_id(
                melt_id=quote_id,
                db=self.db,
                conn=conn,
            )
            melt_quote.state = MeltQuoteState.unpaid
            melt_quote.melt_lock = ""
            melt_quote.melt_lock_expires_at = 0
            await self.crud.update_melt_quote(
                quote=melt_quote,
                db=self.db,
                conn=conn,
            )

        for proof in released_proofs:
            await self.events.submit(
                ProofState(Y=proof.Y, state=ProofSpentState.unspent)
            )
        await self.events.submit(melt_quote)
        return melt_quote

    async def _update_melt_checking_id(
        self,
        quote_id: str,
        checking_id: str,
        *,
        expected_attempt: Optional[str] = None,
        lock_token: Optional[str] = None,
        payment_uncertain: Optional[bool] = None,
    ) -> MeltQuote:
        """Update the backend checking ID within the quote transaction."""
        async with self.db.get_connection(
            locks=[
                LockOptions(
                    table="melt_quotes",
                    select_statement="quote = :quote",
                    parameters={"quote": quote_id},
                )
            ],
        ) as conn:
            melt_quote = await self.crud.get_melt_quote(
                quote_id=quote_id,
                db=self.db,
                conn=conn,
            )
            if not melt_quote:
                raise TransactionError("Melt quote not found.")
            if not await self.db_write.can_finalize_melt_quote(
                melt_quote, expected_attempt, lock_token, conn
            ):
                raise TransactionError("Melt execution lease lost.")
            melt_quote.checking_id = checking_id
            if payment_uncertain is not None:
                melt_quote.payment_uncertain = payment_uncertain
            await self.crud.update_melt_quote(
                quote=melt_quote,
                db=self.db,
                conn=conn,
            )
        return melt_quote

    # ------- TRANSACTIONS -------

    async def mint_quote(self, quote_request: PostMintQuoteRequest) -> MintQuote:
        """Creates a mint quote and stores it in the database.

        Args:
            quote_request (PostMintQuoteRequest): Mint quote request.

        Raises:
            Exception: Quote creation failed.

        Returns:
            MintQuote: Mint quote object.
        """
        logger.trace("called request_mint")
        if not quote_request.amount > 0:
            raise TransactionError("amount must be positive")
        if (
            settings.mint_max_mint_bolt11_sat
            and quote_request.amount > settings.mint_max_mint_bolt11_sat
        ):
            raise TransactionAmountExceedsLimitError(
                f"Maximum mint amount is {settings.mint_max_mint_bolt11_sat} sat."
            )
        if settings.mint_bolt11_disable_mint:
            raise MintingDisabledError("Minting with bolt11 is disabled.")

        unit, method = self._verify_and_get_unit_method(
            quote_request.unit, Method.bolt11.name
        )

        if (
            quote_request.description
            and not self.backends[method][unit].supports_description
        ):
            raise NotAllowedError("Backend does not support descriptions.")

        # Check maximum balance.
        # TODO: Allow setting MINT_MAX_BALANCE per unit
        if settings.mint_max_balance:
            balance, fees_paid = await self.get_unit_balance_and_fees(unit, db=self.db)
            if balance + quote_request.amount > settings.mint_max_balance:
                raise NotAllowedError("Mint has reached maximum balance.")

        logger.trace(f"requesting invoice for {unit.str(quote_request.amount)}")
        invoice_response: InvoiceResponse = await self.backends[method][
            unit
        ].create_invoice(
            amount=Amount(unit=unit, amount=quote_request.amount),
            memo=quote_request.description,
        )
        logger.trace(
            f"got invoice {invoice_response.payment_request} with checking id"
            f" {invoice_response.checking_id}"
        )

        if not (invoice_response.payment_request and invoice_response.checking_id):
            raise LightningError("could not fetch bolt11 payment request from backend")

        quote_amount = invoice_response.amount or Amount(unit, quote_request.amount)
        if quote_amount.unit != unit or quote_amount.amount <= 0:
            raise LightningError("backend returned an invalid mint quote amount")
        if (
            settings.mint_max_mint_bolt11_sat
            and quote_amount.amount > settings.mint_max_mint_bolt11_sat
        ):
            raise TransactionAmountExceedsLimitError(
                f"Maximum mint amount is {settings.mint_max_mint_bolt11_sat} sat."
            )
        if (
            settings.mint_max_balance
            and balance + quote_amount.amount > settings.mint_max_balance
        ):
            raise NotAllowedError("Mint has reached maximum balance.")

        # get invoice expiry time
        invoice_obj = bolt11.decode(invoice_response.payment_request)
        self._verify_mint_quote_invoice_amount(invoice_obj, quote_amount)

        # NOTE: we normalize the request to lowercase to avoid case sensitivity
        # This works with Lightning but might not work with other methods
        request = invoice_response.payment_request.lower()

        now = int(time.time())
        expiry = None
        if settings.mint_quote_ttl is not None:
            expiry = now + settings.mint_quote_ttl
        elif invoice_obj.expiry is not None:
            expiry = invoice_obj.date + invoice_obj.expiry

        quote = MintQuote(
            quote=generate_uuid_v7(),
            method=method.name,
            request=request,
            checking_id=invoice_response.checking_id,
            unit=quote_request.unit,
            amount=quote_amount.amount,
            state=MintQuoteState.unpaid,
            created_time=now,
            expiry=expiry,
            pubkey=quote_request.pubkey,
        )
        await self.crud.store_mint_quote(quote=quote, db=self.db)
        await self.events.submit(quote)

        return quote

    async def get_mint_quote(self, quote_id: str) -> MintQuote:
        """Returns a mint quote. If the quote is not paid, checks with the backend if the associated request is paid.

        Args:
            quote_id (str): ID of the mint quote.

        Raises:
            Exception: Quote not found.

        Returns:
            MintQuote: Mint quote object.
        """
        quote = await self.crud.get_mint_quote(quote_id=quote_id, db=self.db)
        if not quote:
            raise Exception("quote not found")

        unit, method = self._verify_and_get_unit_method(quote.unit, quote.method)

        if quote.unpaid:
            if not quote.checking_id:
                raise CashuError("quote has no checking id")

            now = int(time.time())
            updated = await self.crud.try_update_mint_quote_last_checked(
                quote_id=quote_id,
                last_checked=now,
                rate_limit=settings.mint_quote_backend_check_rate_limit,
                db=self.db,
            )
            if not updated:
                logger.trace(
                    f"Lightning: checking invoice {quote.checking_id} skipped due to rate limit"
                )
                return quote
            quote.last_checked = now

            logger.trace(f"Lightning: checking invoice {quote.checking_id}")
            status: PaymentStatus = await self.backends[method][
                unit
            ].get_invoice_status(quote.checking_id)
            if status.settled:
                # change state to paid in one transaction, it could have been marked paid
                # by the invoice listener in the mean time
                async with self.db.get_connection(
                    locks=[
                        LockOptions(
                            table="mint_quotes",
                            select_statement="quote = :quote",
                            parameters={"quote": quote_id},
                        )
                    ],
                ) as conn:
                    quote = await self.crud.get_mint_quote(
                        quote_id=quote_id, db=self.db, conn=conn
                    )
                    if not quote:
                        raise Exception("quote not found")
                    if quote.unpaid:
                        logger.trace(f"Setting quote {quote_id} as paid")
                        quote.state = MintQuoteState.paid
                        quote.paid_time = now
                        quote.last_checked = now
                        quote.updated_at = now
                        await self.crud.update_mint_quote(
                            quote=quote, db=self.db, conn=conn
                        )
                        await self.events.submit(quote)

        return quote

    async def mint_quote_check(
        self, payload: PostMintQuoteCheckRequest
    ) -> List[MintQuote]:
        """Batch check mint quotes.

        Args:
            payload (PostMintQuoteCheckRequest): Request payload containing quote IDs.

        Returns:
            List[MintQuote]: List of mint quotes matching the request.
        """
        quotes: List[MintQuote] = []
        for quote_id in payload.quotes:
            quote = await self.get_mint_quote(quote_id)
            if not quote:
                raise TransactionError(f"quote {quote_id} not found")
            quotes.append(quote)
        return quotes

    async def mint(
        self,
        *,
        outputs: List[BlindedMessage],
        quote_id: str,
        signature: Optional[str] = None,
    ) -> List[BlindedSignature]:
        """Mints new coins if quote with `quote_id` was paid. Ingest blind messages `outputs` and returns blind signatures `promises`.

        Args:
            outputs (List[BlindedMessage]): Outputs (blinded messages) to sign.
            quote_id (str): Mint quote id.
            witness (Optional[str], optional): NUT-19 witness signature. Defaults to None.

        Raises:
            Exception: Validation of outputs failed.
            Exception: Quote not paid.
            Exception: Quote already issued.
            Exception: Amount to mint does not match quote amount.

        Returns:
            List[BlindedSignature]: Signatures on the outputs.
        """
        await self._verify_outputs(outputs)
        sum_amount_outputs = sum([b.amount for b in outputs])
        # we already know from _verify_outputs that all outputs have the same unit because they have the same keyset
        output_unit = self.keysets[outputs[0].id].unit

        quote = await self.get_mint_quote(quote_id)
        if quote.pending:
            raise QuotePendingError("Mint quote already pending.")
        if quote.issued:
            raise QuoteAlreadyIssuedError()
        if quote.state != MintQuoteState.paid:
            raise QuoteNotPaidError()

        # Also validate quotes created before invoice amount checks were added.
        self._verify_mint_quote_invoice_amount(
            bolt11.decode(quote.request), Amount(Unit[quote.unit], quote.amount)
        )
        if not quote.unit == output_unit.name:
            raise TransactionError("quote unit does not match output unit")
        if not quote.amount == sum_amount_outputs:
            raise TransactionError("amount to mint does not match quote amount")
        if not self._verify_mint_quote_witness(quote, outputs, signature):
            raise QuoteSignatureInvalidError()

        return await self._issue_mint_quotes([quote_id], outputs)

    @staticmethod
    def _is_lock_conflict(exc: BaseException) -> bool:
        """Return True when a database operation failed due to lock timeout or contention."""
        orig = getattr(exc, "orig", None)
        sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
        if sqlstate == "55P03":
            return True
        message = str(exc).lower()
        return any(
            marker in message
            for marker in (
                "55p03",
                "lock timeout",
                "lock_not_available",
                "could not obtain lock",
                "database is locked",
                "failed to acquire database locks",
            )
        )

    async def _raise_for_quote_lock_conflict(
        self,
        quote_ids: Sequence[str],
        exc: BaseException,
    ) -> None:
        """Translate quote-lock acquisition exhaustion into a protocol quote-state error."""
        try:
            async with self.db.get_connection() as conn:
                for quote_id in quote_ids:
                    quote = await self.crud.get_mint_quote(
                        quote_id=quote_id, db=self.db, conn=conn
                    )
                    if quote is None:
                        continue
                    if quote.pending:
                        raise QuotePendingError("Mint quote already pending.") from exc
                    if quote.issued:
                        raise QuoteAlreadyIssuedError() from exc
                    if quote.state != MintQuoteState.paid:
                        raise QuoteNotPaidError() from exc
        except CashuError:
            raise
        except Exception:
            pass
        raise QuotePendingError("Mint quote already pending.") from exc

    async def _issue_mint_quotes(
        self,
        quote_ids: Sequence[str],
        outputs: List[BlindedMessage],
    ) -> List[BlindedSignature]:
        """Atomically store outputs, sign them, and finalize the mint quote state."""
        await anyio.lowlevel.checkpoint_if_cancelled()
        commit_started = False
        cancelled_attempt = False
        cancellation: Optional[asyncio.CancelledError] = None
        shield_waiter: Optional[asyncio.Future[List[BlindedSignature]]] = None

        def _caller_cancelled() -> bool:
            return cancellation is not None or (
                shield_waiter is not None and shield_waiter.cancelled()
            )

        async def _attempt() -> List[BlindedSignature]:
            nonlocal commit_started, cancelled_attempt
            issued_quotes: List[MintQuote] = []
            promises: List[BlindedSignature] = []
            accounting_event_ids: List[str] = []
            pending_cancel: Optional[asyncio.CancelledError] = None
            quote_locked = False
            storing_outputs = False
            try:
                async with self.db.get_connection(
                    locks=[mint_quotes_lock(quote_ids)]
                ) as conn:
                    quote_locked = True
                    locked_quotes = (
                        await self.db_write._verify_mint_quotes_for_issuance(
                            quote_ids, conn=conn
                        )
                    )
                    await self._verify_outputs_not_stored(outputs, conn=conn)
                    storing_outputs = True
                    await self._store_blinded_messages(
                        outputs, mint_id=quote_ids[0], conn=conn
                    )
                    storing_outputs = False
                    token = _accounting_witness_var.set(accounting_event_ids)
                    try:
                        promises = await self._sign_blinded_messages(outputs, conn)
                    finally:
                        _accounting_witness_var.reset(token)
                    issued_quotes = await self.db_write._mark_mint_quotes_issued(
                        locked_quotes, conn=conn
                    )
                    if _caller_cancelled():
                        cancelled_attempt = True
                        raise asyncio.CancelledError()
                    commit_started = True
            except IntegrityError as exc:
                if storing_outputs:
                    await self._verify_outputs_not_stored(outputs)
                    raise OutputsArePendingError() from exc
                raise
            except asyncio.CancelledError as exc:
                if not (
                    commit_started
                    and await self._mint_commit_succeeded(
                        quote_ids, outputs, promises, accounting_event_ids
                    )
                ):
                    raise
                pending_cancel = exc
            except Exception as exc:
                if not quote_locked and self._is_lock_conflict(exc):
                    await self._raise_for_quote_lock_conflict(quote_ids, exc)
                if storing_outputs and self._is_lock_conflict(exc):
                    await self._verify_outputs_not_stored(outputs)
                    raise OutputsArePendingError() from exc
                if not (
                    commit_started
                    and await self._mint_commit_succeeded(
                        quote_ids, outputs, promises, accounting_event_ids
                    )
                ):
                    raise

            for issued_quote in issued_quotes:
                await self.events.submit(issued_quote)
            if pending_cancel is not None:
                raise pending_cancel
            return promises

        task = asyncio.create_task(_attempt())
        shield_waiter = asyncio.shield(task)
        try:
            return await shield_waiter
        except asyncio.CancelledError as exc:
            cancellation = exc

        if not commit_started and not cancelled_attempt:
            cancelled_attempt = True
            task.cancel()

        with anyio.CancelScope(shield=True):
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError as exc:
                    if not task.done():
                        cancellation = exc
                except Exception:
                    break

        try:
            if not task.cancelled():
                worker_exc = task.exception()
                if worker_exc is not None:
                    raise worker_exc
        except BaseException:
            raise cancellation
        raise cancellation

    async def _mint_commit_succeeded(
        self,
        quote_ids: Sequence[str],
        outputs: List[BlindedMessage],
        promises: List[BlindedSignature],
        accounting_event_ids: Sequence[str],
    ) -> bool:
        """Check whether this issuance attempt committed before a lost commit response."""
        if (
            not quote_ids
            or not outputs
            or len(promises) != len(outputs)
            or not accounting_event_ids
        ):
            return False
        canonical_bs = [
            self._normalize_blinded_message_b(output.B_) for output in outputs
        ]
        try:
            async with self.db.get_connection(
                locks=[mint_quotes_lock(quote_ids)]
            ) as conn:
                for event_id in accounting_event_ids:
                    if not await self.crud.has_keyset_accounting_event(
                        db=self.db, event_id=event_id, conn=conn
                    ):
                        return False
                for quote_id in quote_ids:
                    quote = await self.crud.get_mint_quote(
                        quote_id=quote_id, db=self.db, conn=conn
                    )
                    if not quote or not quote.issued:
                        return False
                stored = await self.crud.get_mint_quote_outputs(
                    mint_id=quote_ids[0],
                    b_s=canonical_bs,
                    db=self.db,
                    conn=conn,
                )
                if stored is None:
                    return False
                return [
                    (idx, row.id, row.amount, row.B_, row.C_) for idx, row in stored
                ] == [
                    (i, output.id, output.amount, b_hex, promise.C_)
                    for i, (output, b_hex, promise) in enumerate(
                        zip(outputs, canonical_bs, promises)
                    )
                ]
        except Exception:
            return False

    async def mint_batch(
        self,
        payload: PostMintBatchRequest,
    ) -> List[BlindedSignature]:
        """Batch mint tokens.

        Args:
            payload (PostMintBatchRequest): Request payload containing quote IDs, outputs, and signatures.

        Raises:
            Exception: Validation of outputs failed.
            Exception: Quote not paid.
            Exception: Quote already issued.
            Exception: Amount to mint does not match quote amount.

        Returns:
            List[BlindedSignature]: Signatures on the outputs.
        """
        if not payload.quotes:
            raise TransactionError("batch must not be empty")

        if len(set(payload.quotes)) != len(payload.quotes):
            raise BatchDuplicateQuotesError()

        if payload.signatures and len(payload.signatures) != len(payload.quotes):
            raise TransactionError("signatures length must match quotes length")

        await self._verify_outputs(payload.outputs)
        # we already know from _verify_outputs that all outputs have the same unit because they have the same keyset
        output_unit = self.keysets[payload.outputs[0].id].unit
        sum_amount_outputs = sum([b.amount for b in payload.outputs])

        quotes: List[MintQuote] = []
        for quote_id in payload.quotes:
            quote = await self.get_mint_quote(quote_id)
            if not quote:
                raise TransactionError(f"quote {quote_id} not found")
            quotes.append(quote)

        # Check payment method consistency
        methods = set([q.method for q in quotes])
        if len(methods) > 1:
            raise TransactionError("all quotes must have the same method")
        if Method.bolt11.name not in methods:
            raise TransactionError("all quotes must be of bolt11 method")

        # Check currency unit consistency
        units = set([q.unit for q in quotes])
        if len(units) > 1:
            raise TransactionError("all quotes must have the same unit")
        if units.pop() != output_unit.name:
            raise TransactionError("quote unit does not match output unit")

        for quote in quotes:
            if quote.pending:
                raise QuotePendingError("mint quote already pending")
            if quote.issued:
                raise QuoteAlreadyIssuedError()
            if quote.state != MintQuoteState.paid:
                raise QuoteNotPaidError()
            self._verify_mint_quote_invoice_amount(
                bolt11.decode(quote.request), Amount(Unit[quote.unit], quote.amount)
            )

        # Check amount balance
        if payload.quote_amounts:
            if len(payload.quote_amounts) != len(quotes):
                raise TransactionError("quote_amounts length must match quotes length")
            for i, quote in enumerate(quotes):
                if (
                    quote.method == Method.bolt11.name
                    and payload.quote_amounts[i] != quote.amount
                ):
                    raise TransactionError(
                        f"quote amount {payload.quote_amounts[i]} does not match quote {quote.quote} amount {quote.amount}"
                    )
                if payload.quote_amounts[i] > quote.amount:
                    raise TransactionError(
                        f"quote amount {payload.quote_amounts[i]} exceeds quote {quote.quote} amount {quote.amount}"
                    )

        quote_amounts = payload.quote_amounts or [q.amount for q in quotes]
        if Method.bolt11.name in methods:
            if sum(quote_amounts) != sum_amount_outputs:
                raise TransactionError(
                    "amount to mint does not match quote amounts sum"
                )
        else:
            if sum_amount_outputs > sum(quote_amounts):
                raise TransactionError("amount to mint exceeds quote amounts sum")

        # Signature validation (NUT-20)
        for i, quote in enumerate(quotes):
            sig = payload.signatures[i] if payload.signatures else None

            if not quote.pubkey and sig:
                raise QuoteSignatureInvalidError()

            # The spec says msg_to_sign = quote_id[i] || B_0 || B_1 || ... || B_(n-1)
            # This logic is inside self._verify_mint_quote_witness, let's reuse it.
            if not self._verify_mint_quote_witness(quote, payload.outputs, sig):
                raise QuoteSignatureInvalidError()

        return await self._issue_mint_quotes(payload.quotes, payload.outputs)

    def create_internal_melt_quote(
        self, mint_quote: MintQuote, melt_quote: PostMeltQuoteRequest
    ) -> PaymentQuoteResponse:
        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, Method.bolt11.name
        )
        # NOTE: we normalize the request to lowercase to avoid case sensitivity
        # This works with Lightning but might not work with other methods
        request = melt_quote.request.lower()

        if not request == mint_quote.request:
            raise TransactionError("bolt11 requests do not match")
        if not mint_quote.unit == melt_quote.unit:
            raise TransactionError("units do not match")
        if not mint_quote.method == method.name:
            raise TransactionError("methods do not match")
        if mint_quote.paid:
            raise InvoiceAlreadyPaidError("mint quote already paid")
        if mint_quote.issued:
            raise QuoteAlreadyIssuedError("mint quote already issued")
        if not mint_quote.unpaid:
            raise TransactionError("mint quote is not unpaid")

        if not mint_quote.checking_id:
            raise TransactionError("mint quote has no checking id")
        if melt_quote.is_mpp:
            raise TransactionError("internal payments do not support mpp")

        internal_fee = Amount(unit, 0)  # no internal fees
        amount = Amount(unit, mint_quote.amount)

        payment_quote = PaymentQuoteResponse(
            checking_id=mint_quote.checking_id,
            amount=amount,
            fee=internal_fee,
        )
        logger.info(
            f"Issuing internal melt quote: {request} ->"
            f" {mint_quote.quote} ({amount.str()} + {internal_fee.str()} fees)"
        )

        return payment_quote

    def validate_payment_quote(
        self, melt_quote: PostMeltQuoteRequest, payment_quote: PaymentQuoteResponse
    ):
        # payment quote validation
        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, Method.bolt11.name
        )
        if not payment_quote.checking_id:
            raise Exception("quote has no checking id")
        # verify that payment quote amount is as expected
        if (
            melt_quote.is_mpp
            and melt_quote.mpp_amount != payment_quote.amount.to(Unit.msat).amount
        ):
            logger.error(
                f"expected {payment_quote.amount.to(Unit.msat).amount} msat but got {melt_quote.mpp_amount}"
            )
            raise AmountMismatchError("quote amount not as requested")
        # make sure the backend returned the amount with a correct unit
        if not payment_quote.amount.unit == unit:
            raise TransactionError("payment quote amount units do not match")
        # fee from the backend must be in the same unit as the amount
        if not payment_quote.fee.unit == unit:
            raise TransactionError("payment quote fee units do not match")

    async def melt_quote(
        self, melt_quote: PostMeltQuoteRequest
    ) -> PostMeltQuoteResponse:
        """Creates a melt quote and stores it in the database.

        Args:
            melt_quote (PostMeltQuoteRequest): Melt quote request.

        Raises:
            Exception: Quote invalid.
            Exception: Quote already paid.
            Exception: Quote already issued.

        Returns:
            PostMeltQuoteResponse: Melt quote response.
        """
        if settings.mint_bolt11_disable_melt:
            raise NotAllowedError("Melting with bol11 is disabled.")

        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, Method.bolt11.name
        )

        # NOTE: we normalize the request to lowercase to avoid case sensitivity
        # This works with Lightning but might not work with other methods
        request = melt_quote.request.lower()

        expiry = self.backends[method][unit].validate_payment_request(request)

        # check if there is a mint quote with the same payment request
        # so that we would be able to handle the transaction internally
        # and therefore respond with internal transaction fees (0 for now)
        mint_quote = await self.crud.get_mint_quote(request=request, db=self.db)
        if mint_quote and mint_quote.unit == melt_quote.unit:
            # check if the melt quote is partial and error if it is.
            # it's just not possible to handle this case
            if melt_quote.is_mpp:
                raise TransactionError("internal mpp not allowed.")
            payment_quote = self.create_internal_melt_quote(mint_quote, melt_quote)
        else:
            # not internal
            # verify that the backend supports mpp if the quote request has an amount
            if melt_quote.is_mpp and not self.backends[method][unit].supports_mpp:
                raise TransactionError("backend does not support mpp.")
            # get payment quote by backend
            payment_quote = await self.backends[method][unit].get_payment_quote(
                melt_quote=melt_quote
            )

        self.validate_payment_quote(melt_quote, payment_quote)

        # verify that the amount of the proofs is not larger than the maximum allowed
        if (
            settings.mint_max_melt_bolt11_sat
            and payment_quote.amount.to(unit).amount > settings.mint_max_melt_bolt11_sat
        ):
            raise NotAllowedError(
                f"Maximum melt amount is {settings.mint_max_melt_bolt11_sat} sat."
            )

        # A quote may expire before its payment request, but never after it.
        now = int(time.time())
        if settings.melt_quote_ttl is not None:
            quote_expiry = now + settings.melt_quote_ttl
            expiry = min(expiry, quote_expiry) if expiry is not None else quote_expiry

        quote = MeltQuote(
            quote=generate_uuid_v7(),
            method=method.name,
            request=request,
            checking_id=payment_quote.checking_id,
            unit=unit.name,
            amount=payment_quote.amount.to(unit).amount,
            state=MeltQuoteState.unpaid,
            fee_reserve=payment_quote.fee.to(unit).amount,
            created_time=now,
            expiry=expiry,
        )
        await self.db_write._store_melt_quote(quote)
        await self.events.submit(quote)

        return PostMeltQuoteResponse(
            quote=quote.quote,
            amount=quote.amount,
            unit=quote.unit,
            method=quote.method,
            request=quote.request,
            fee_reserve=quote.fee_reserve,
            state=quote.state.value,
            expiry=quote.expiry,
        )

    async def _resolve_melt_payment_status(
        self, melt_quote: MeltQuote, lock_token: Optional[str] = None
    ) -> Tuple[MeltQuote, PaymentStatus]:
        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, melt_quote.method
        )
        try:
            status = await asyncio.wait_for(
                self.backends[method][unit].get_payment_status(melt_quote.checking_id),
                timeout=min(10, settings.mint_melt_lease_seconds / 2),
            )
        except Exception as e:
            logger.error(
                f"Lightning backend error: could not check payment status for melt quote {melt_quote.quote}: {e}"
            )
            status = PaymentStatus(
                result=PaymentStatusResult.ERROR,
                error_message=str(e),
            )

        logger.debug(f"State: {status.result}")
        match status.result:
            case PaymentStatusResult.SETTLED:
                logger.debug(f"Setting quote {melt_quote.quote} as paid")
                melt_quote = await self._finalize_melt_paid(
                    melt_quote.quote,
                    fee_paid=(
                        status.fee.to(unit, round="up").amount if status.fee else None
                    ),
                    preimage=status.preimage,
                    lock_token=lock_token,
                    expected_attempt=melt_quote.attempt,
                )
            case PaymentStatusResult.FAILED:
                if melt_quote.payment_uncertain:
                    # Await a definitive outcome before completing reconciliation.
                    return melt_quote, status
                logger.debug(f"Setting quote {melt_quote.quote} as unpaid")
                melt_quote = await self._finalize_melt_failed(
                    melt_quote.quote,
                    expected_attempt=melt_quote.attempt,
                    lock_token=lock_token,
                )
            case (
                PaymentStatusResult.PENDING
                | PaymentStatusResult.NOT_FOUND
                | PaymentStatusResult.ERROR
            ):
                pass

        return melt_quote, status

    async def get_melt_quote(self, quote_id: str) -> MeltQuote:
        """Returns a melt quote.

        If the melt quote is pending, checks status of the payment with the backend.
            - If settled, sets the quote as paid and invalidates pending proofs (commit).
            - If failed, sets the quote as unpaid and unsets pending proofs (rollback).

        A valid execution lease blocks reconciliation by other workers. Recovery
        claims expired ownership before checking status. Ambiguous payments keep
        their proofs reserved until settlement is confirmed.

        Args:
            quote_id (str): ID of the melt quote.

        Raises:
            Exception: Quote not found.

        Returns:
            MeltQuote: Melt quote object.
        """
        melt_quote = await self.crud.get_melt_quote(quote_id=quote_id, db=self.db)
        if not melt_quote:
            raise Exception("quote not found")

        await self._restore_melt_change_dleq(melt_quote)

        # Complete the proof stage of internal settlement.
        if melt_quote.paid:
            pending_proofs = await self.crud.get_pending_proofs_for_quote(
                quote_id=quote_id,
                db=self.db,
            )
            if pending_proofs:
                claimed = await self.db_write.claim_melt_quote_lease(melt_quote)
                if not claimed:
                    return melt_quote
                return await self._finalize_melt_paid(
                    quote_id,
                    fee_paid=melt_quote.fee_paid,
                    preimage=melt_quote.payment_preimage,
                    lock_token=claimed.melt_lock,
                    expected_attempt=claimed.attempt,
                )

        # we only check the state with the backend if there is no associated internal
        # mint quote for this melt quote
        mint_quote = await self.crud.get_mint_quote(
            request=melt_quote.request, db=self.db
        )

        is_internal = mint_quote is not None and mint_quote.unit == melt_quote.unit

        if melt_quote.pending:
            claimed = await self.db_write.claim_melt_quote_lease(melt_quote)
            if claimed:
                try:
                    if is_internal:
                        proofs = await self.crud.get_pending_proofs_for_quote(
                            quote_id=quote_id, db=self.db
                        )
                        await self.melt_mint_settle_internally(claimed, proofs)
                        melt_quote = await self._finalize_melt_paid(
                            quote_id,
                            lock_token=claimed.melt_lock,
                            expected_attempt=claimed.attempt,
                        )
                    else:
                        melt_quote, _ = await self._resolve_melt_payment_status(
                            claimed, lock_token=claimed.melt_lock
                        )
                finally:
                    await self.db_write.unlock_melt_quote(quote_id, claimed.melt_lock)

        return melt_quote

    async def melt_mint_settle_internally(
        self, melt_quote_arg: MeltQuote, proofs: List[Proof]
    ) -> MeltQuote:
        """Settles a melt quote internally if there is a mint quote with the same payment request.

        `proofs` are passed to determine the ecash input transaction fees for this melt quote.

        Args:
            melt_quote (MeltQuote): Melt quote to settle.
            proofs (List[Proof]): Proofs provided for paying the Lightning invoice.

        Raises:
            Exception: Melt quote already paid.
            Exception: Melt quote already issued.

        Returns:
            MeltQuote: Settled melt quote.
        """
        if not melt_quote_arg.pending:
            raise TransactionError("melt quote is not pending")

        # first we check if there is a mint quote with the same payment request
        # so that we can handle the transaction internally without the backend
        mint_quote = await self.crud.get_mint_quote(
            request=melt_quote_arg.request, db=self.db
        )
        if not mint_quote:
            return melt_quote_arg

        # settle externally if units are different
        if mint_quote.unit != melt_quote_arg.unit:
            return melt_quote_arg

        async with self.db.get_connection(
            locks=[
                LockOptions(
                    table="mint_quotes",
                    select_statement="quote = :mint_quote",
                    parameters={"mint_quote": mint_quote.quote},
                ),
                LockOptions(
                    table="melt_quotes",
                    select_statement="quote = :melt_quote",
                    parameters={"melt_quote": melt_quote_arg.quote},
                ),
            ],
        ) as conn:
            mint_quote = await self.crud.get_mint_quote(
                quote_id=mint_quote.quote,
                db=self.db,
                conn=conn,
            )
            if not mint_quote:
                raise TransactionError("Mint quote not found.")

            melt_quote = await self.crud.get_melt_quote(
                quote_id=melt_quote_arg.quote,
                db=self.db,
                conn=conn,
            )
            if not melt_quote:
                raise TransactionError("Melt quote not found.")

            if not await self.db_write.can_finalize_melt_quote(
                melt_quote,
                melt_quote_arg.attempt,
                melt_quote_arg.melt_lock or None,
                conn,
            ):
                raise TransactionError("Melt execution lease lost.")

            if melt_quote.paid:
                raise InvoiceAlreadyPaidError("melt quote already paid")
            if not melt_quote.pending:
                raise TransactionError("melt quote is not pending")
            if melt_quote.expiry is not None and melt_quote.expiry < time.time():
                raise QuoteExpiredError("quote expired")

            if mint_quote.amount != melt_quote.amount:
                raise AmountMismatchError("amounts do not match")
            if melt_quote.request != mint_quote.request:
                raise TransactionError("bolt11 requests do not match")
            if mint_quote.method != melt_quote.method:
                raise TransactionError("methods do not match")

            if mint_quote.paid:
                raise InvoiceAlreadyPaidError("mint quote already paid")
            if mint_quote.issued:
                raise QuoteAlreadyIssuedError("mint quote already issued")
            if mint_quote.state != MintQuoteState.unpaid:
                raise TransactionError("mint quote is not unpaid")

            logger.info(
                f"Settling bolt11 payment internally: {melt_quote.quote} ->"
                f" {mint_quote.quote} ({melt_quote.amount} {melt_quote.unit})"
            )

            paid_time = int(time.time())
            melt_quote.fee_paid = 0  # no internal fees
            melt_quote.state = MeltQuoteState.paid
            melt_quote.paid_time = paid_time

            mint_quote.state = MintQuoteState.paid
            mint_quote.paid_time = paid_time
            mint_quote.updated_at = paid_time

            await self.crud.update_melt_quote(
                quote=melt_quote,
                db=self.db,
                conn=conn,
            )
            await self.crud.update_mint_quote(
                quote=mint_quote,
                db=self.db,
                conn=conn,
            )

        await self.events.submit(melt_quote)
        await self.events.submit(mint_quote)

        return melt_quote

    async def async_melt(
        self,
        *,
        proofs: List[Proof],
        quote: str,
        outputs: Optional[List[BlindedMessage]] = None,
    ) -> PostMeltQuoteResponse:
        """Invalidates proofs and pays a Lightning invoice asynchronously.

        Locks the melt quote and proofs as PENDING before returning, then runs
        the Lightning payment in the background.

        Args:
            proofs (List[Proof]): Proofs provided for paying the Lightning invoice
            quote (str): ID of the melt quote.
            outputs (Optional[List[BlindedMessage]]): Blank outputs for returning overpaid fees to the wallet.

        Returns:
            PostMeltQuoteResponse: Melt quote response after PENDING is committed.
        """
        melt_quote = await self._prepare_melt(
            proofs=proofs, quote=quote, outputs=outputs
        )

        async def melt_task():
            try:
                await self._execute_melt_payment(melt_quote, proofs, outputs)
            except Exception as e:
                logger.error(f"Error in background melt task: {e}")

        task = asyncio.create_task(melt_task())
        self.melt_tasks.add(task)
        task.add_done_callback(self.melt_tasks.discard)
        return PostMeltQuoteResponse.from_melt_quote(melt_quote)

    async def melt(
        self,
        *,
        proofs: List[Proof],
        quote: str,
        outputs: Optional[List[BlindedMessage]] = None,
    ) -> PostMeltQuoteResponse:
        """Invalidates proofs and pays a Lightning invoice.

        Args:
            proofs (List[Proof]): Proofs provided for paying the Lightning invoice
            quote (str): ID of the melt quote.
            outputs (Optional[List[BlindedMessage]]): Blank outputs for returning overpaid fees to the wallet.

        Raises:
            e: Lightning payment unsuccessful

        Returns:
            PostMeltQuoteResponse: Melt quote response.
        """
        melt_quote = await self._prepare_melt(
            proofs=proofs, quote=quote, outputs=outputs
        )
        return await self._execute_melt_payment(melt_quote, proofs, outputs)

    async def _prepare_melt(
        self,
        *,
        proofs: List[Proof],
        quote: str,
        outputs: Optional[List[BlindedMessage]] = None,
    ) -> MeltQuote:
        """Validates a melt request and durably sets the quote and proofs to pending."""
        # make sure we're allowed to melt
        if self.disable_melt and settings.mint_disable_melt_on_error:
            raise NotAllowedError("Melt is disabled. Please contact the operator.")

        # get melt quote and check if it was already paid
        melt_quote = await self.get_melt_quote(quote_id=quote)
        if melt_quote.paid:
            raise InvoiceAlreadyPaidError(
                f"melt quote is not unpaid: {melt_quote.state}"
            )
        if melt_quote.pending:
            raise QuotePendingError(f"melt quote is not unpaid: {melt_quote.state}")

        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, melt_quote.method
        )

        # make sure that the proofs are in the same unit as the quote
        self._verify_proofs_unit(proofs, expected_unit=unit)

        await self._verify_transaction(
            proofs=proofs,
            outputs=outputs,
            quote=quote,
            skip_output_amount_check=True,
            expected_output_unit=unit,
            verify_input_output_balance=False,
        )

        # verify that the amount of the input proofs is equal to the amount of the quote
        total_provided = sum_proofs(proofs)
        input_fees = self.get_fees_for_proofs(proofs)
        total_needed = melt_quote.amount + melt_quote.fee_reserve + input_fees
        # we need the fees specifically for lightning to return the overpaid fees
        fee_reserve_provided = total_provided - melt_quote.amount - input_fees
        if total_provided < total_needed:
            raise TransactionError(
                f"not enough inputs provided for melt. Provided: {total_provided}, needed: {total_needed}"
            )
        if fee_reserve_provided < melt_quote.fee_reserve:
            raise TransactionError(
                f"not enough fee reserve provided for melt. Provided fee reserve: {fee_reserve_provided}, needed: {melt_quote.fee_reserve}"
            )

        if melt_quote.expiry is not None and melt_quote.expiry < time.time():
            raise QuoteExpiredError("quote expired")

        async with self.db.get_connection(
            locks=[
                LockOptions(
                    table="melt_quotes",
                    select_statement="checking_id = :checking_id",
                    parameters={"checking_id": melt_quote.checking_id},
                ),
                ProofLockOptions(Ys=[p.Y for p in proofs]),
            ],
        ) as conn:
            if outputs:
                await asyncio.wait_for(
                    self._store_blinded_messages(
                        outputs, melt_id=melt_quote.quote, conn=conn
                    ),
                    timeout=settings.mint_melt_execution_timeout_seconds,
                )
            melt_quote = await self.db_write.verify_and_set_melt_quote_pending(
                quote=melt_quote,
                proofs=proofs,
                keysets=self.keysets,
                conn=conn,
                get_checking_id=self.backends[method][unit].get_payment_checking_id,
            )

        return melt_quote

    async def _execute_melt_payment(
        self,
        melt_quote: MeltQuote,
        proofs: List[Proof],
        outputs: Optional[List[BlindedMessage]],
    ) -> PostMeltQuoteResponse:
        lock_token = melt_quote.melt_lock
        try:
            async with maintain_melt_lease(self.db_write, melt_quote):
                try:
                    return await asyncio.wait_for(
                        self._execute_melt_payment_with_lease(
                            melt_quote, proofs, outputs
                        ),
                        timeout=settings.mint_melt_execution_timeout_seconds,
                    )
                except asyncio.TimeoutError:
                    logger.warning(f"Melt execution timed out: {melt_quote.quote}")
                    # Cancelling a local task does not cancel a Lightning payment.
                    current = await self.crud.get_melt_quote(
                        quote_id=melt_quote.quote, db=self.db
                    )
                    assert current is not None
                    return PostMeltQuoteResponse.from_melt_quote(current)
        finally:
            # Terminal finalization already clears the lease atomically. All
            # other exits release only ownership, leaving PENDING proofs reserved.
            await self.db_write.unlock_melt_quote(melt_quote.quote, lock_token)

    async def _execute_melt_payment_with_lease(
        self,
        melt_quote: MeltQuote,
        proofs: List[Proof],
        outputs: Optional[List[BlindedMessage]],
    ) -> PostMeltQuoteResponse:
        """Pays the Lightning invoice for a pending melt quote and finalizes it."""
        unit, method = self._verify_and_get_unit_method(
            melt_quote.unit, melt_quote.method
        )

        if melt_quote.state != MeltQuoteState.pending:
            raise Exception("melt quote must be pending to execute it")

        try:
            # if the melt corresponds to an internal mint, mark both as paid
            melt_quote = await self.melt_mint_settle_internally(melt_quote, proofs)
            if melt_quote.state == MeltQuoteState.paid:
                # we settled internally
                melt_quote = await self._finalize_melt_paid(
                    melt_quote.quote,
                    fee_paid=melt_quote.fee_paid,
                    preimage=melt_quote.payment_preimage,
                    lock_token=melt_quote.melt_lock,
                    expected_attempt=melt_quote.attempt,
                )
                return PostMeltQuoteResponse.from_melt_quote(melt_quote)
            # Expiry during preparation is still safe to roll back before payment.
            if melt_quote.expiry is not None and melt_quote.expiry < time.time():
                raise QuoteExpiredError("quote expired")
        except Exception as e:
            logger.debug(f"Melt failed before backend payment: {e}")
            await self._finalize_melt_failed(
                melt_quote.quote,
                expected_attempt=melt_quote.attempt,
                lock_token=melt_quote.melt_lock,
            )
            raise e

        if melt_quote.state != MeltQuoteState.pending:
            raise Exception("melt quote must be pending to execute it")

        # quote not paid yet (not internal), pay it with the backend
        logger.debug(f"Lightning: pay invoice {melt_quote.request}")
        try:
            fee_limit_msat = (
                Amount(Unit[melt_quote.unit], melt_quote.fee_reserve)
                .to(Unit.msat)
                .amount
            )
            payment = await self.backends[method][unit].pay_invoice(
                melt_quote, fee_limit_msat
            )
            logger.debug(
                f"Melt – Result: {payment.result.name}: preimage: {payment.preimage},"
                f" fee: {payment.fee.str() if payment.fee is not None else 'None'}"
            )
            if payment.checking_id and payment.checking_id != melt_quote.checking_id:
                logger.warning(
                    f"pay_invoice returned different checking_id: {payment.checking_id} than melt quote: {melt_quote.checking_id}. Will use it for potentially checking payment status later."
                )
        except Exception as e:
            logger.error(f"Exception during pay_invoice: {e}")
            payment = PaymentResponse(
                result=PaymentResult.ERROR,
                error_message=str(e),
            )

        # A response for this send establishes that it completed or was accepted.
        # Exceptions/ERROR do not: the request may still be reaching the backend.
        melt_quote = await self._update_melt_checking_id(
            melt_quote.quote,
            payment.checking_id or melt_quote.checking_id,
            expected_attempt=melt_quote.attempt,
            lock_token=melt_quote.melt_lock,
            payment_uncertain=payment.error,
        )

        match payment.result:
            case PaymentResult.ERROR:
                # Keep the payment uncertain after releasing execution ownership.
                return PostMeltQuoteResponse.from_melt_quote(melt_quote)

            case PaymentResult.FAILED:
                logger.debug(
                    f"Payment state is {payment.result.name}.{' Error: ' + payment.error_message + '.' if payment.error_message else ''} Checking status for {melt_quote.checking_id}."
                )
                melt_quote, status = await self._resolve_melt_payment_status(
                    melt_quote, lock_token=melt_quote.melt_lock
                )
                if melt_quote.paid:
                    return PostMeltQuoteResponse.from_melt_quote(melt_quote)
                if status.failed and melt_quote.unpaid:
                    if status.error_message:
                        logger.error(f"Status check error: {status.error_message}")
                    raise LightningPaymentFailedError(
                        f"Lightning payment failed{': ' + payment.error_message if payment.error_message else ''}."
                    )
                return PostMeltQuoteResponse.from_melt_quote(melt_quote)

            case PaymentResult.SETTLED:
                melt_quote = await self._finalize_melt_paid(
                    melt_quote.quote,
                    fee_paid=(
                        payment.fee.to(unit, round="up").amount if payment.fee else None
                    ),
                    preimage=payment.preimage,
                    lock_token=melt_quote.melt_lock,
                    expected_attempt=melt_quote.attempt,
                )
                return PostMeltQuoteResponse.from_melt_quote(melt_quote)

            case PaymentResult.PENDING | _:
                logger.debug(
                    f"Lightning payment is {payment.result.name}: {payment.checking_id}"
                )
                return PostMeltQuoteResponse.from_melt_quote(melt_quote)

        melt_quote = await self._finalize_melt_paid(
            melt_quote.quote,
            fee_paid=melt_quote.fee_paid,
            preimage=melt_quote.payment_preimage,
            lock_token=melt_quote.melt_lock,
            expected_attempt=melt_quote.attempt,
        )
        return PostMeltQuoteResponse.from_melt_quote(melt_quote)

    async def swap(
        self,
        *,
        proofs: List[Proof],
        outputs: List[BlindedMessage],
        keyset: Optional[MintKeyset] = None,
    ):
        """Consumes proofs and prepares new promises based on the amount swap. Used for swapping tokens
        Before sending or for redeeming tokens for new ones that have been received by another wallet.

        Args:
            proofs (List[Proof]): Proofs to be invalidated for the swap.
            outputs (List[BlindedMessage]): New outputs that should be signed in return.
            keyset (Optional[MintKeyset], optional): Keyset to use. Uses default keyset if not given. Defaults to None.

        Raises:
            Exception: Validation of proofs or outputs failed

        Returns:
            List[BlindedSignature]: New promises (signatures) for the outputs.
        """
        logger.trace("swap called")
        await self._verify_transaction(
            proofs=proofs,
            outputs=outputs,
        )
        await self.db_write._verify_spent_proofs_and_set_pending(
            proofs, keysets=self.keysets
        )
        finalized = False
        try:
            async with self.db.get_connection(
                locks=[ProofLockOptions(Ys=[p.Y for p in proofs], timeout=None)],
            ) as conn:
                await self._store_blinded_messages(outputs, keyset=keyset, conn=conn)

                # Calculate fees
                proofs_by_keyset: Dict[str, List[Proof]] = {}
                for p in proofs:
                    proofs_by_keyset.setdefault(p.id, []).append(p)
                keyset_fees = {}
                for keyset_id, keyset_proofs in proofs_by_keyset.items():
                    keyset_fees[keyset_id] = self.get_fees_for_proofs(keyset_proofs)

                await self.db_write.finalize_pending_proofs(
                    proofs=proofs,
                    keysets=self.keysets,
                    keyset_fees=keyset_fees,
                    conn=conn,
                )
                promises = await self._sign_blinded_messages(outputs, conn)
            finalized = True
        except Exception as e:
            logger.trace(f"swap failed: {e}")
            raise e
        finally:
            if not finalized:
                await self.db_write._unset_proofs_pending(
                    proofs, keysets=self.keysets, spent=False
                )

        logger.trace("swap successful")
        return promises

    async def restore(
        self, outputs: List[BlindedMessage]
    ) -> Tuple[List[BlindedMessage], List[BlindedSignature]]:
        signatures: List[BlindedSignature] = []
        return_outputs: List[BlindedMessage] = []
        async with self.db.get_connection() as conn:
            for output in outputs:
                logger.trace(f"looking for promise: {output}")
                try:
                    candidate_bs = self._lookup_blinded_message_keys(output.B_)
                    comp_lower, uncomp_lower = self._blinded_point_encodings(output.B_)
                    lower_bs = list(dict.fromkeys((comp_lower, uncomp_lower)))
                except TransactionError:
                    candidate_bs = [output.B_]
                    lower_bs = []
                promise = await self.crud.get_blind_signature_for_point(
                    candidate_bs=candidate_bs,
                    lower_bs=lower_bs,
                    db=self.db,
                    conn=conn,
                )
                if promise is not None:
                    promise.dleq = self._generate_dleq(output, promise)
                    signatures.append(promise)
                    return_outputs.append(output)
                    logger.trace(f"promise found: {promise}")
        return return_outputs, signatures

    # ------- BLIND SIGNATURES -------

    def _generate_dleq(self, output: BlindedMessage, promise: BlindedSignature) -> DLEQ:
        B_ = PublicKey(bytes.fromhex(output.B_))
        if promise.id not in self.keysets:
            raise TransactionError(f"keyset {promise.id} not found")
        keyset = self.keysets[promise.id]
        if promise.amount not in keyset.private_keys:
            raise TransactionError(
                f"keyset {promise.id} does not support amount {promise.amount}"
            )
        private_key_amount = keyset.private_keys[promise.amount]
        C_, e, s = b_dhke.step2_bob(B_, private_key_amount)
        if C_.format().hex() != promise.C_:
            raise TransactionError("restored signature does not match promise")
        return DLEQ(e=e.to_hex(), s=s.to_hex())

    async def _store_blinded_messages(
        self,
        outputs: List[BlindedMessage],
        keyset: Optional[MintKeyset] = None,
        mint_id: Optional[str] = None,
        melt_id: Optional[str] = None,
        swap_id: Optional[str] = None,
        conn: Optional[Connection] = None,
    ) -> None:
        """Stores previously verified blinded messages in the database.

        Keyset activity is checked during output verification. Honor accepted
        outputs even if their keyset has rotated before storage.

        Args:
            outputs (List[BlindedMessage]): Blinded messages to store.
            keyset (Optional[MintKeyset], optional): Keyset to use. Uses default keyset if not given. Defaults to None.
            conn: (Optional[Connection], optional): Database connection to reuse. Will create a new one if not given. Defaults to None.
        """
        ordered_outputs: List[_PendingOutputWrite] = []
        for i, output in enumerate(outputs):
            if output.id not in self.keysets:
                raise TransactionError(f"keyset {output.id} not found")
            keyset = keyset or self.keysets[output.id]
            if output.id != keyset.id:
                raise TransactionError("keyset id does not match output id")
            b_hex = self._normalize_blinded_message_b(output.B_)
            ordered_outputs.append(
                _PendingOutputWrite(
                    order_index=i,
                    output=output,
                    keyset_id=keyset.id,
                    canonical_b=b_hex,
                )
            )

        async with self.db.get_connection(conn) as conn:
            for item in sorted(ordered_outputs, key=lambda entry: entry.canonical_b):
                logger.trace(f"Storing blinded message with keyset {item.keyset_id}.")
                await self.crud.store_blinded_message(
                    id=item.keyset_id,
                    amount=item.output.amount,
                    b_=item.canonical_b,
                    mint_id=mint_id,
                    melt_id=melt_id,
                    swap_id=swap_id,
                    order_index=item.order_index,
                    db=self.db,
                    conn=conn,
                )
                logger.trace(f"Stored blinded message for {item.output.amount}")

    async def _sign_blinded_messages(
        self,
        outputs: List[BlindedMessage],
        conn: Optional[Connection] = None,
    ) -> list[BlindedSignature]:
        """Generates a promises (Blind signatures) for given amount and returns a pair (amount, C').

        Important: When a promises is once created it should be considered issued to the user since the user
        will always be able to restore promises later through the backup restore endpoint. That means that additional
        checks in the code that might decide not to return these promises should be avoided once this function is
        called. Only call this function if the transaction is fully validated!

        Args:
            B_s (List[BlindedMessage]): Blinded secret (point on curve)
            keyset (Optional[MintKeyset], optional): Which keyset to use. Private keys will be taken from this keyset.
                If not given will use the keyset of the first output. Defaults to None.
            conn: (Optional[Connection], optional): Database connection to reuse. Will create a new one if not given. Defaults to None.
        Returns:
            list[BlindedSignature]: Generated BlindedSignatures.
        """
        signatures: List[BlindedSignature] = []
        signature_updates: List[_PendingSignatureWrite] = []
        issued_by_keyset: Dict[str, int] = {}
        for i, output in enumerate(outputs):
            b_hex = self._normalize_blinded_message_b(output.B_)
            B_ = PublicKey(bytes.fromhex(b_hex))
            if output.id not in self.keysets:
                raise TransactionError(f"keyset {output.id} not found")
            keyset = self.keysets[output.id]
            if output.id != keyset.id:
                raise TransactionError("keyset id does not match output id")
            keyset_id = output.id
            logger.trace(f"Generating promise with keyset {keyset_id}.")
            private_key_amount = keyset.private_keys[output.amount]
            C_, e, s = b_dhke.step2_bob(B_, private_key_amount)
            c_hex = C_.format().hex()
            signature_updates.append(
                _PendingSignatureWrite(
                    order_index=i,
                    canonical_b=b_hex,
                    raw_b=output.B_,
                    amount=output.amount,
                    c_hex=c_hex,
                )
            )
            signatures.append(
                BlindedSignature(
                    id=keyset_id,
                    amount=output.amount,
                    C_=c_hex,
                    dleq=DLEQ(e=e.to_hex(), s=s.to_hex()),
                )
            )
            issued_by_keyset[keyset_id] = (
                issued_by_keyset.get(keyset_id, 0) + output.amount
            )

        witness_ids = _accounting_witness_var.get()
        melt_signing_id = _melt_signing_id_var.get()
        async with self.db.get_connection(conn) as conn:
            for item in sorted(
                signature_updates,
                key=lambda entry: (entry.canonical_b, entry.raw_b, entry.order_index),
            ):
                logger.trace(
                    f"crud: _generate_promise storing promise for {item.amount}"
                )
                if melt_signing_id is not None:
                    await self.crud.update_melt_blinded_message_signature(
                        melt_id=melt_signing_id,
                        amount=item.amount,
                        raw_b=item.raw_b,
                        normalized_b=item.canonical_b,
                        c_=item.c_hex,
                        order_index=item.order_index,
                        db=self.db,
                        conn=conn,
                    )
                else:
                    await self.crud.update_blinded_message_signature(
                        amount=item.amount,
                        b_=item.canonical_b,
                        c_=item.c_hex,
                        db=self.db,
                        conn=conn,
                    )
                logger.trace(
                    f"crud: _generate_promise stored promise for {item.amount}"
                )

            for keyset_id in sorted(issued_by_keyset):
                amount = issued_by_keyset[keyset_id]
                if witness_ids is not None:
                    event_id = uuid.uuid4().hex
                    if await self.crud.bump_keyset_balance_for_attempt(
                        db=self.db,
                        keyset=self.keysets[keyset_id],
                        amount=amount,
                        event_id=event_id,
                        conn=conn,
                    ):
                        witness_ids.append(event_id)
                else:
                    await self.crud.bump_keyset_balance(
                        db=self.db,
                        keyset=self.keysets[keyset_id],
                        amount=amount,
                        conn=conn,
                    )

            return signatures
