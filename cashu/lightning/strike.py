import secrets
from decimal import ROUND_CEILING, Decimal
from typing import AsyncGenerator, Dict, Optional, Union

import bolt11
import httpx
from loguru import logger
from pydantic import BaseModel

from ..core.base import Amount, MeltQuote, Unit
from ..core.errors import AmountlessInvoiceNotSupportedError, QuoteExpiredError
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
)

USDT = "USDT"


def _response_error(response: httpx.Response, exc: httpx.HTTPStatusError) -> str:
    try:
        data = response.json()
    except ValueError:
        return response.text or str(exc)
    if isinstance(data, dict) and "detail" in data:
        return str(data["detail"])
    return response.text or str(exc)


class StrikeAmount(BaseModel):
    amount: str
    currency: str


class StrikeRate(BaseModel):
    amount: str
    sourceCurrency: str
    targetCurrency: str


class StrikeCreateInvoiceResponse(BaseModel):
    invoiceId: str
    amount: StrikeAmount
    state: str
    description: str


class StrikePaymentQuoteResponse(BaseModel):
    lightningNetworkFee: StrikeAmount
    paymentQuoteId: str
    validUntil: str
    amount: StrikeAmount
    totalFee: StrikeAmount
    totalAmount: StrikeAmount


class InvoiceQuoteResponse(BaseModel):
    quoteId: str
    description: str
    lnInvoice: str
    expiration: str
    expirationInSec: int
    targetAmount: StrikeAmount
    sourceAmount: StrikeAmount
    conversionRate: StrikeRate


class StrikePaymentResponse(BaseModel):
    paymentId: str
    state: str
    result: str
    completed: Optional[str]
    delivered: Optional[str]
    amount: StrikeAmount
    totalFee: StrikeAmount
    lightningNetworkFee: StrikeAmount
    totalAmount: StrikeAmount
    lightning: Dict[str, StrikeAmount]


PAYMENT_RESULT_MAP = {
    "PENDING": PaymentResult.PENDING,
    "COMPLETED": PaymentResult.SETTLED,
    "FAILED": PaymentResult.FAILED,
}

PAYMENT_STATUS_RESULT_MAP = {
    "PENDING": PaymentStatusResult.PENDING,
    "COMPLETED": PaymentStatusResult.SETTLED,
    "FAILED": PaymentStatusResult.FAILED,
}


INVOICE_STATUS_RESULT_MAP = {
    "PENDING": PaymentStatusResult.PENDING,
    "UNPAID": PaymentStatusResult.PENDING,
    "PAID": PaymentStatusResult.SETTLED,
    "CANCELLED": PaymentStatusResult.FAILED,
}


class StrikeWallet(LightningBackend):
    """https://docs.strike.me/api/"""

    supported_units = {Unit.sat, Unit.msat, Unit.usd, Unit.eur}
    supports_description: bool = False
    currency_map = {Unit.sat: "BTC", Unit.msat: "BTC", Unit.usd: "USD", Unit.eur: "EUR"}

    def fee_int(
        self,
        strike_quote: Union[StrikePaymentQuoteResponse, StrikePaymentResponse],
        unit: Unit,
    ) -> int:
        fee_str = strike_quote.totalFee.amount
        fee = Decimal(0)
        if strike_quote.totalFee.currency == self.currency_map[Unit.sat]:
            if unit == Unit.sat:
                fee = Decimal(fee_str) * 100_000_000
            elif unit == Unit.msat:
                fee = Decimal(fee_str) * 100_000_000_000
        elif strike_quote.totalFee.currency in [
            self.currency_map[Unit.usd],
            self.currency_map[Unit.eur],
            USDT,
        ]:
            fee = Decimal(fee_str) * 100
        else:
            raise Exception(
                f"Unexpected currency {strike_quote.totalFee.currency} in fee"
            )
        return int(fee.to_integral_value(rounding=ROUND_CEILING))

    def __init__(self, unit: Unit, **kwargs):
        self.assert_unit_supported(unit)
        self.unit = unit
        self.endpoint = "https://api.strike.me"
        self.currency = self.currency_map[self.unit]

        self.auth = {"Authorization": f"Bearer {settings.mint_strike_key}"}
        self.client = self._create_client()

    def _create_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            verify=not settings.debug,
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
        invoice = bolt11.decode(request)
        if not invoice.amount_msat:
            raise AmountlessInvoiceNotSupportedError("invoice has no amount.")
        if invoice.has_expired():
            raise QuoteExpiredError("invoice expired")
        return invoice.expiry_time

    async def status(self) -> StatusResponse:
        try:
            r = await self.client.get(url=f"{self.endpoint}/v1/balances", timeout=15)
            r.raise_for_status()
        except Exception as exc:
            return StatusResponse(
                error_message=f"Failed to connect to {self.endpoint} due to: {exc}",
                balance=Amount(self.unit, 0),
            )

        try:
            data = r.json()
        except Exception:
            return StatusResponse(
                error_message=(
                    f"Failed to connect to {self.endpoint}, got: '{r.text[:200]}...'"
                ),
                balance=Amount(self.unit, 0),
            )

        for balance in data:
            if balance["currency"] == self.currency:
                return StatusResponse(
                    error_message=None,
                    balance=Amount.from_float(float(balance["total"]), self.unit),
                )

        # if the unit is USD but no USD balance was found, we try USDT
        if self.unit == Unit.usd:
            for balance in data:
                if balance["currency"] == USDT:
                    self.currency = USDT
                    return StatusResponse(
                        error_message=None,
                        balance=Amount.from_float(float(balance["total"]), self.unit),
                    )

        return StatusResponse(
            error_message=f"Could not find balance for currency {self.currency}",
            balance=Amount(self.unit, 0),
        )

    async def create_invoice(
        self,
        amount: Amount,
        memo: Optional[str] = None,
        description_hash: Optional[bytes] = None,
        unhashed_description: Optional[bytes] = None,
    ) -> InvoiceResponse:
        self.assert_unit_supported(amount.unit)

        payload = {
            "correlationId": secrets.token_hex(16),
            "description": memo or "Invoice for order 123",
            "amount": {"amount": amount.to_float_string(), "currency": self.currency},
        }
        try:
            r = await self.client.post(url=f"{self.endpoint}/v1/invoices", json=payload)
            r.raise_for_status()
        except httpx.RequestError as exc:
            return InvoiceResponse(ok=False, error_message=str(exc))
        except httpx.HTTPStatusError as exc:
            return InvoiceResponse(
                ok=False, error_message=_response_error(exc.response, exc)
            )

        invoice = StrikeCreateInvoiceResponse.model_validate(r.json())

        try:
            payload = {"descriptionHash": secrets.token_hex(32)}
            r2 = await self.client.post(
                f"{self.endpoint}/v1/invoices/{invoice.invoiceId}/quote", json=payload
            )
            r2.raise_for_status()
        except httpx.RequestError as exc:
            return InvoiceResponse(ok=False, error_message=str(exc))
        except httpx.HTTPStatusError as exc:
            return InvoiceResponse(
                ok=False, error_message=_response_error(exc.response, exc)
            )

        quote = InvoiceQuoteResponse.model_validate(r2.json())
        return InvoiceResponse(
            ok=True, checking_id=invoice.invoiceId, payment_request=quote.lnInvoice
        )

    async def get_payment_quote(
        self, melt_quote: PostMeltQuoteRequest
    ) -> PaymentQuoteResponse:
        bolt11 = melt_quote.request
        try:
            r = await self.client.post(
                url=f"{self.endpoint}/v1/payment-quotes/lightning",
                json={"sourceCurrency": self.currency, "lnInvoice": bolt11},
                timeout=None,
            )
            r.raise_for_status()
        except httpx.RequestError:
            raise
        except Exception:
            error_message = r.json()["data"]["message"]
            raise Exception(error_message)
        strike_quote = StrikePaymentQuoteResponse.model_validate(r.json())
        if strike_quote.amount.currency != self.currency:
            raise Exception(
                f"Expected currency {self.currency}, got {strike_quote.amount.currency}"
            )
        amount = Amount.from_float(float(strike_quote.amount.amount), self.unit)
        fee = self.fee_int(strike_quote, self.unit)

        quote = PaymentQuoteResponse(
            amount=amount,
            checking_id=strike_quote.paymentQuoteId,
            fee=Amount(self.unit, fee),
        )
        return quote

    async def pay_invoice(
        self, quote: MeltQuote, fee_limit_msat: int
    ) -> PaymentResponse:
        # we need to get the checking_id of this quote
        try:
            r = await self.client.patch(
                url=f"{self.endpoint}/v1/payment-quotes/{quote.checking_id}/execute",
                timeout=None,
            )
            r.raise_for_status()
        except httpx.RequestError as exc:
            return PaymentResponse(
                result=PaymentResult.ERROR,
                checking_id=quote.checking_id,
                error_message=str(exc),
            )
        except Exception:
            error_message = r.json()["data"]["message"]
            return PaymentResponse(
                result=PaymentResult.FAILED, error_message=error_message
            )

        payment = StrikePaymentResponse.model_validate(r.json())
        fee = self.fee_int(payment, self.unit)
        return PaymentResponse(
            result=PAYMENT_RESULT_MAP[payment.state],
            checking_id=payment.paymentId,
            fee=Amount(self.unit, fee),
        )

    async def get_invoice_status(self, checking_id: str) -> PaymentStatus:
        try:
            r = await self.client.get(url=f"{self.endpoint}/v1/invoices/{checking_id}")
            r.raise_for_status()
            data = r.json()
            result = INVOICE_STATUS_RESULT_MAP.get(
                data.get("state"), PaymentStatusResult.ERROR
            )
            return PaymentStatus(result=result)
        except httpx.HTTPStatusError as exc:
            result = (
                PaymentStatusResult.NOT_FOUND
                if exc.response.status_code == 404
                else PaymentStatusResult.ERROR
            )
            return PaymentStatus(result=result, error_message=exc.response.text)
        except Exception as exc:
            return PaymentStatus(
                result=PaymentStatusResult.ERROR, error_message=str(exc)
            )

    async def get_payment_status(self, checking_id: str) -> PaymentStatus:
        try:
            r = await self.client.get(url=f"{self.endpoint}/v1/payments/{checking_id}")
            r.raise_for_status()
            payment = StrikePaymentResponse.model_validate(r.json())
            fee = self.fee_int(payment, self.unit)
            result = PAYMENT_STATUS_RESULT_MAP.get(
                payment.state, PaymentStatusResult.ERROR
            )
            return PaymentStatus(
                result=result,
                fee=Amount(self.unit, fee),
            )
        except httpx.HTTPStatusError as exc:
            result = (
                PaymentStatusResult.NOT_FOUND
                if exc.response.status_code == 404
                else PaymentStatusResult.ERROR
            )
            return PaymentStatus(result=result, error_message=exc.response.text)
        except Exception as exc:
            return PaymentStatus(
                result=PaymentStatusResult.ERROR, error_message=str(exc)
            )

    async def paid_invoices_stream(self) -> AsyncGenerator[str, None]:  # type: ignore
        raise NotImplementedError("paid_invoices_stream not implemented")
