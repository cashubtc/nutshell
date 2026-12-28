import asyncio
import json
import os
import random
from collections import OrderedDict
from typing import AsyncGenerator, Dict, Optional

import httpx
from bolt11 import (
    Bolt11Exception,
    decode,
)
from loguru import logger

from ..core.base import Amount, MeltQuote, Unit
from ..core.errors import AmountlessInvoiceNotSupportedError, QuoteExpiredError
from ..core.helpers import fee_reserve
from ..core.models import PostMeltQuoteRequest
from ..core.settings import settings
from .base import (
    InvoiceResponse,
    LightningBackend,
    PaymentQuoteResponse,
    PaymentResponse,
    PaymentResult,
    PaymentStatus,
    PaymentStatusResult,
    StatusResponse,
    Unsupported,
)
from .http import STREAM_READ_TIMEOUT, http_timeout

CLN_PAYMENT_STATUS_COMPLETE = "complete"
CLN_PAYMENT_STATUS_PENDING = "pending"
CLN_PAYMENT_STATUS_FAILED = "failed"

# CLN JSON-RPC error codes where xpay fails before dispatching an HTLC
# (`injectpaymentonion` is never called, so `listpays` has no entry).
# https://github.com/ElementsProject/lightning/blob/master/common/jsonrpc_errors.h
CLN_PRE_DISPATCH_FAILURE_CODES = frozenset(
    {
        -32700,  # JSONRPC2_PARSE_ERROR
        -32600,  # JSONRPC2_INVALID_REQUEST
        -32601,  # JSONRPC2_METHOD_NOT_FOUND
        -32602,  # JSONRPC2_INVALID_PARAMS
        205,  # PAY_ROUTE_NOT_FOUND
        206,  # PAY_ROUTE_TOO_EXPENSIVE
        207,  # PAY_INVOICE_EXPIRED
        210,  # PAY_STOPPED_RETRYING (askrene initial route deadline)
        213,  # PAY_INVOICE_PREAPPROVAL_DECLINED
        215,  # PAY_INSUFFICIENT_FUNDS
        216,  # PAY_UNREACHABLE
        217,  # PAY_USER_ERROR
        220,  # PAY_DESTINATION_INSUFFICIENT_CAPACITY
        1501,  # RUNE_NOT_AUTHORIZED
        1502,  # RUNE_NOT_PERMITTED
        1503,  # RUNE_BLACKLISTED
    }
)
# CLN JSON-RPC error codes where xpay reports failure after dispatching an HTLC
# (verified against `listpays` so pending/settled attempts still take precedence).
CLN_POST_DISPATCH_FAILURE_CODES = frozenset(
    {
        203,  # PAY_DESTINATION_PERM_FAIL
        209,  # PAY_UNSPECIFIED_ERROR
    }
)
MAX_PRE_DISPATCH_FAILURES = 1024

# https://docs.corelightning.org/reference/listpays
PAYMENT_RESULT_MAP = {
    CLN_PAYMENT_STATUS_COMPLETE: PaymentResult.SETTLED,
    CLN_PAYMENT_STATUS_PENDING: PaymentResult.PENDING,
    CLN_PAYMENT_STATUS_FAILED: PaymentResult.FAILED,
}
PAYMENT_STATUS_RESULT_MAP = {
    "complete": PaymentStatusResult.SETTLED,
    "pending": PaymentStatusResult.PENDING,
    "failed": PaymentStatusResult.FAILED,
}

# https://docs.corelightning.org/reference/lightning-listinvoices
INVOICE_RESULT_MAP = {
    "paid": PaymentStatusResult.SETTLED,
    "unpaid": PaymentStatusResult.PENDING,
    "expired": PaymentStatusResult.FAILED,
}


class CLNRestWallet(LightningBackend):
    supported_units = {Unit.sat, Unit.msat}
    unit = Unit.sat
    supports_mpp = settings.mint_clnrest_enable_mpp
    supports_incoming_payment_stream: bool = True
    supports_description: bool = True

    def __init__(self, unit: Unit = Unit.sat, **kwargs):
        self.assert_unit_supported(unit)
        self.unit = unit
        rune_settings = settings.mint_clnrest_rune
        if not rune_settings:
            raise Exception("missing rune for clnrest")
        # load from file or use as is
        if os.path.exists(rune_settings):
            with open(rune_settings) as f:
                rune = f.read()
            rune = rune.strip()
        else:
            rune = rune_settings
        self.rune = rune

        url = settings.mint_clnrest_url
        if not url:
            raise Exception("missing url for clnrest")
        if not rune:
            raise Exception("missing rune for clnrest")

        self.url = url[:-1] if url.endswith("/") else url
        self.url = (
            f"https://{self.url}" if not self.url.startswith("http") else self.url
        )
        self.auth = {
            "rune": self.rune,
            "accept": "application/json",
        }

        self.cert = settings.mint_clnrest_cert or False
        self.client = self._create_client()
        self.last_pay_index = 0
        self._pre_dispatch_failures: OrderedDict[str, str] = OrderedDict()

    def _record_pre_dispatch_failure(
        self, checking_id: str, error_message: str
    ) -> None:
        cache: Optional[OrderedDict[str, str]] = getattr(
            self, "_pre_dispatch_failures", None
        )
        if cache is None:
            cache = OrderedDict()
            self._pre_dispatch_failures = cache
        cache[checking_id] = error_message
        cache.move_to_end(checking_id)
        while len(cache) > MAX_PRE_DISPATCH_FAILURES:
            cache.popitem(last=False)

    def _clear_pre_dispatch_failure(self, checking_id: str) -> None:
        cache: Optional[OrderedDict[str, str]] = getattr(
            self, "_pre_dispatch_failures", None
        )
        if cache is not None:
            cache.pop(checking_id, None)

    def _pop_pre_dispatch_failure(self, checking_id: str) -> Optional[str]:
        cache: Optional[OrderedDict[str, str]] = getattr(
            self, "_pre_dispatch_failures", None
        )
        if cache is None:
            return None
        return cache.pop(checking_id, None)

    def _create_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.url,
            verify=self.cert,
            headers=self.auth,
            timeout=None,
        )

    async def startup(self) -> None:
        if self.client.is_closed:
            self.client = self._create_client()

    async def cleanup(self) -> None:
        try:
            await self.client.aclose()
        except RuntimeError as e:
            logger.warning(f"Error closing wallet connection: {e}")

    def validate_payment_request(self, request: str) -> int:
        invoice = decode(request)
        if not invoice.amount_msat:
            raise AmountlessInvoiceNotSupportedError("invoice has no amount.")
        if invoice.has_expired():
            raise QuoteExpiredError("invoice expired")
        return invoice.expiry_time

    async def status(self) -> StatusResponse:
        r = await self.client.post("/v1/listfunds", timeout=5)
        r.raise_for_status()
        if r.is_error or "message" in r.json():
            try:
                data = r.json()
                error_message = data["message"]
            except Exception:
                error_message = r.text
            return StatusResponse(
                error_message=(
                    f"Failed to connect to {self.url}, got: '{error_message}...'"
                ),
                balance=Amount(self.unit, 0),
            )

        data = r.json()
        if len(data) == 0:
            return StatusResponse(error_message="no data", balance=Amount(self.unit, 0))
        balance_msat = int(sum([c["our_amount_msat"] for c in data["channels"]]))
        return StatusResponse(balance=Amount(self.unit, balance_msat // 1000))

    async def create_invoice(
        self,
        amount: Amount,
        memo: Optional[str] = None,
        description_hash: Optional[bytes] = None,
        unhashed_description: Optional[bytes] = None,
        **kwargs,
    ) -> InvoiceResponse:
        self.assert_unit_supported(amount.unit)
        label = f"lbl{random.random()}"
        data: Dict = {
            "amount_msat": amount.to(Unit.msat, round="up").amount,
            "description": memo,
            "label": label,
        }
        if description_hash and not unhashed_description:
            raise Unsupported(
                "'description_hash' unsupported by CLNRestWallet, "
                "provide 'unhashed_description'"
            )

        if unhashed_description:
            data["description"] = unhashed_description.decode("utf-8")

        if kwargs.get("expiry"):
            data["expiry"] = kwargs["expiry"]

        if kwargs.get("preimage"):
            data["preimage"] = kwargs["preimage"]

        r = await self.client.post(
            "/v1/invoice",
            data=data,
        )

        if r.is_error or "message" in r.json():
            try:
                data = r.json()
                error_message = data["message"]
            except Exception:
                error_message = r.text

            return InvoiceResponse(
                ok=False,
                error_message=error_message,
            )

        data = r.json()
        assert "payment_hash" in data
        assert "bolt11" in data
        return InvoiceResponse(
            ok=True,
            checking_id=data["payment_hash"],
            payment_request=data["bolt11"],
        )

    async def pay_invoice(
        self, quote: MeltQuote, fee_limit_msat: int
    ) -> PaymentResponse:
        try:
            invoice = decode(quote.request)
        except Bolt11Exception as exc:
            error_message = str(exc)
            if quote.checking_id:
                self._record_pre_dispatch_failure(quote.checking_id, error_message)
            return PaymentResponse(
                result=PaymentResult.FAILED,
                error_message=error_message,
            )

        checking_id: str = getattr(invoice, "payment_hash", None) or quote.checking_id
        if checking_id:
            self._clear_pre_dispatch_failure(checking_id)

        if not invoice.amount_msat or invoice.amount_msat <= 0:
            error_message = "0 amount invoices are not allowed"
            if checking_id:
                self._record_pre_dispatch_failure(checking_id, error_message)
            return PaymentResponse(
                result=PaymentResult.FAILED,
                error_message=error_message,
            )

        quote_amount_msat = Amount(Unit[quote.unit], quote.amount).to(Unit.msat).amount
        post_data = {
            "invstring": quote.request,
            "maxfee": fee_limit_msat,
        }

        # Handle Multi-Mint payout where we must only pay part of the invoice amount
        logger.trace(f"{quote_amount_msat = }, {invoice.amount_msat = }")
        if quote_amount_msat != invoice.amount_msat:
            logger.trace("Detected Multi-Nut payment")
            if self.supports_mpp:
                post_data["partial_msat"] = quote_amount_msat
            else:
                error_message = "mint does not support MPP"
                logger.error(error_message)
                if checking_id:
                    self._record_pre_dispatch_failure(checking_id, error_message)
                return PaymentResponse(
                    result=PaymentResult.FAILED, error_message=error_message
                )
        r = await self.client.post("/v1/xpay", data=post_data, timeout=None)

        parsed: object = None
        json_valid = False
        try:
            parsed = r.json()
            json_valid = True
        except Exception:
            pass

        is_error_payload = isinstance(parsed, dict) and "message" in parsed
        if (
            r.is_error
            or not json_valid
            or not isinstance(parsed, dict)
            or is_error_payload
        ):
            error_data: Optional[Dict] = parsed if isinstance(parsed, dict) else None
            error_message = (
                str(error_data["message"])
                if error_data is not None and "message" in error_data
                else r.text
            )
            code = error_data.get("code") if error_data is not None else None
            if type(code) is int and code in CLN_PRE_DISPATCH_FAILURE_CODES:
                if checking_id:
                    self._record_pre_dispatch_failure(checking_id, error_message)
                return PaymentResponse(
                    result=PaymentResult.FAILED, error_message=error_message
                )
            if type(code) is int and code in CLN_POST_DISPATCH_FAILURE_CODES:
                return PaymentResponse(
                    result=PaymentResult.FAILED, error_message=error_message
                )
            return PaymentResponse(
                result=PaymentResult.ERROR, error_message=error_message
            )

        data = parsed

        preimage = data["payment_preimage"]
        fee_msat = int(data["amount_sent_msat"]) - int(data["amount_msat"])

        return PaymentResponse(
            result=PaymentResult.SETTLED,
            checking_id=checking_id,
            fee=Amount(unit=Unit.msat, amount=fee_msat) if fee_msat else None,
            preimage=preimage,
        )

    async def get_invoice_status(self, checking_id: str) -> PaymentStatus:
        try:
            r = await self.client.post(
                "/v1/listinvoices",
                data={"payment_hash": checking_id},
            )
            r.raise_for_status()
            data = r.json()

            if r.is_error or "message" in data or data.get("invoices") is None:
                raise Exception("error in cln response")
            if not data["invoices"]:
                return PaymentStatus(result=PaymentStatusResult.NOT_FOUND)
            result = INVOICE_RESULT_MAP.get(
                data["invoices"][0]["status"], PaymentStatusResult.ERROR
            )
            return PaymentStatus(
                result=result,
            )
        except Exception as e:
            logger.error(f"Error getting invoice status: {e}")
            return PaymentStatus(result=PaymentStatusResult.ERROR, error_message=str(e))

    async def get_payment_status(self, checking_id: str) -> PaymentStatus:
        try:
            r = await self.client.post(
                "/v1/listpays",
                data={"payment_hash": checking_id},
            )
            r.raise_for_status()
            data = r.json()

            if r.is_error or "message" in data or data.get("pays") is None:
                message = data.get("message") or data
                raise Exception(f"error in clnrest response: {message}")

            pays = data["pays"]
            if not pays:
                pre_dispatch_error = self._pop_pre_dispatch_failure(checking_id)
                if pre_dispatch_error is not None:
                    return PaymentStatus(
                        result=PaymentStatusResult.FAILED,
                        error_message=pre_dispatch_error,
                    )
                return PaymentStatus(
                    result=PaymentStatusResult.NOT_FOUND,
                    error_message="payment not found",
                )

            self._clear_pre_dispatch_failure(checking_id)

            pay = next(
                (pay for pay in pays if pay["status"] == CLN_PAYMENT_STATUS_PENDING),
                None,
            )
            if pay is None:
                pay = next(
                    (
                        pay
                        for pay in pays
                        if pay["status"] == CLN_PAYMENT_STATUS_COMPLETE
                    ),
                    None,
                )
            if pay is None and all(
                pay["status"] == CLN_PAYMENT_STATUS_FAILED for pay in pays
            ):
                pay = pays[-1]
            if pay is None:
                return PaymentStatus(
                    result=PaymentStatusResult.ERROR,
                    error_message="unknown payment status",
                )

            result = PAYMENT_STATUS_RESULT_MAP.get(pay["status"])
            if result is None:
                return PaymentStatus(
                    result=PaymentStatusResult.ERROR,
                    error_message="unknown payment status",
                )

            fee_msat, preimage = None, None
            if result == PaymentStatusResult.SETTLED:
                fee_msat = int(pay["amount_sent_msat"]) - int(pay["amount_msat"])
                preimage = pay["preimage"]

            return PaymentStatus(
                result=result,
                fee=Amount(unit=Unit.msat, amount=fee_msat) if fee_msat else None,
                preimage=preimage,
            )
        except Exception as e:
            logger.error(f"Error getting payment status: {e}")
            return PaymentStatus(result=PaymentStatusResult.ERROR, error_message=str(e))

    async def paid_invoices_stream(self) -> AsyncGenerator[str, None]:
        # call listinvoices to determine the last pay_index
        r = await self.client.post("/v1/listinvoices")
        r.raise_for_status()
        data = r.json()
        if r.is_error or "message" in data:
            raise Exception("error in cln response")
        last_invoice_paid_invoice = next(
            (i for i in reversed(data["invoices"]) if i["status"] == "paid"), None
        )
        last_pay_index = (
            last_invoice_paid_invoice.get("pay_index")
            if last_invoice_paid_invoice
            else 0
        )
        self.last_pay_index = last_pay_index

        retry_delay = 0
        max_retry_delay = settings.mint_retry_exponential_backoff_max_delay

        while True:
            try:
                url = "/v1/waitanyinvoice"
                async with self.client.stream(
                    "POST",
                    url,
                    data={
                        "lastpay_index": self.last_pay_index,
                    },
                    timeout=http_timeout(STREAM_READ_TIMEOUT),
                ) as r:
                    # Reset retry delay on successful connection
                    retry_delay = 0
                    async for line in r.aiter_lines():
                        inv = json.loads(line)
                        if "code" in inv and "message" in inv:
                            logger.error("Error in paid_invoices_stream:", inv)
                            raise Exception(inv["message"])
                        try:
                            paid = inv["status"] == "paid"
                            if not paid:
                                continue
                            last_pay_index = inv.get("pay_index")
                            if not last_pay_index:
                                logger.error(f"missing pay_index in invoice: {inv}")
                                raise Exception("missing pay_index in invoice")
                            self.last_pay_index = last_pay_index
                        except Exception as e:
                            logger.error(f"Error in paid_invoices_stream: {e}")
                            continue
                        logger.trace(f"paid invoice: {inv}")
                        payment_hash = inv.get("payment_hash")
                        if payment_hash:
                            yield payment_hash

            except httpx.ReadTimeout:
                logger.debug("CLN REST invoice wait timed out; reconnecting")
            except Exception as exc:
                logger.error(
                    f"lost connection to clnrest invoices stream: '{exc}', retrying in {retry_delay}"
                    " seconds"
                )
                await asyncio.sleep(retry_delay)

                # Exponential backoff
                retry_delay = max(
                    settings.mint_retry_exponential_backoff_base_delay,
                    min(retry_delay * 2, max_retry_delay),
                )

    async def get_payment_quote(
        self, melt_quote: PostMeltQuoteRequest
    ) -> PaymentQuoteResponse:
        invoice_obj = decode(melt_quote.request)
        assert invoice_obj.amount_msat, "invoice has no amount."
        assert invoice_obj.amount_msat > 0, "invoice has 0 amount."
        amount_msat = (
            melt_quote.mpp_amount if melt_quote.is_mpp else (invoice_obj.amount_msat)
        )
        fees_msat = fee_reserve(amount_msat)
        fees = Amount(unit=Unit.msat, amount=fees_msat)
        amount = Amount(unit=Unit.msat, amount=amount_msat)
        return PaymentQuoteResponse(
            checking_id=invoice_obj.payment_hash,
            fee=fees.to(self.unit, round="up"),
            amount=amount.to(self.unit, round="up"),
        )
