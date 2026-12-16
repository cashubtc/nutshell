"""Cryptographic helpers matching Nutshell and CDK v0.18.0."""

from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Optional, Tuple

from bip32 import BIP32
from coincurve import PrivateKey, PublicKey
from mnemonic import Mnemonic

DOMAIN_SEPARATOR = b"Secp256k1_HashToCurve_Cashu_"

# secp256k1 generator point G (compressed, 33 bytes).
# Used strictly as a non-zero placeholder for spent melt-input proofs whose C
# was stored as '' due to Nutshell bug #1199.
SECP256K1_GENERATOR_HEX = (
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
SECP256K1_GENERATOR_BYTES = bytes.fromhex(SECP256K1_GENERATOR_HEX)

_V1_KEYSET_ID_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_V2_KEYSET_ID_RE = re.compile(r"^01[0-9a-fA-F]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_hex_pubkey(raw: str) -> Tuple[bytes, bool]:
    """Parse a secp256k1 public key from hex and return (compressed_33_bytes, was_noncanonical).

    Accepts historical Nutshell keys that may contain whitespace, uppercase hex,
    or 65-byte uncompressed (04...) secp256k1 encodings (cf. Nutshell m047 / PR #1305).
    """
    cleaned = _WHITESPACE_RE.sub("", raw)
    if not cleaned:
        raise ValueError("Empty public key")
    raw_bytes = bytes.fromhex(cleaned)
    pubkey = PublicKey(raw_bytes)
    compressed = pubkey.format(compressed=True)
    was_noncanonical = cleaned != compressed.hex()
    return compressed, was_noncanonical


def is_valid_hex64(value: str) -> bool:
    """Return True if value is a 64-char hex string (32-byte hash/scalar)."""
    return bool(_HEX64_RE.fullmatch(value))


def is_supported_keyset_id(keyset_id: str) -> bool:
    """Return True if keyset_id is a NUT-02 v1 (16-hex) or v2 (01 + 64-hex) ID."""
    return bool(
        _V1_KEYSET_ID_RE.fullmatch(keyset_id) or _V2_KEYSET_ID_RE.fullmatch(keyset_id)
    )


def hash_to_curve(message: bytes) -> bytes:
    """Compute NUT-00 hash_to_curve(message) returning 33-byte compressed pubkey."""
    msg_hash = hashlib.sha256(DOMAIN_SEPARATOR + message).digest()
    for counter in range(2**16):
        candidate = (
            b"\x02" + hashlib.sha256(msg_hash + counter.to_bytes(4, "little")).digest()
        )
        try:
            return PublicKey(candidate).format(compressed=True)
        except Exception:
            continue
    raise ValueError("hash_to_curve failed to find a valid curve point")


def seed_bytes_from_inputs(
    *, mnemonic: Optional[str] = None, seed: Optional[str] = None
) -> bytes:
    """Convert BIP-39 mnemonic or legacy raw MINT_PRIVATE_KEY seed into BIP32 seed bytes.

    Matches both Nutshell (`cashu/mint/startup.py`) and CDK v0.18.0
    (`crates/cdk-mintd/src/config_service.rs::discover_signing_identity`):
    - mnemonic: BIP-39 normalized seed with empty passphrase (`to_seed(mnemonic, "")`)
    - raw seed: UTF-8 bytes of the string (`seed.as_bytes()`)
    """
    if mnemonic and seed:
        raise ValueError("Provide either mnemonic or seed, not both")
    if mnemonic:
        mnemo = Mnemonic("english")
        normalized = " ".join(mnemonic.strip().split())
        if not mnemo.check(normalized):
            raise ValueError("Invalid BIP-39 mnemonic checksum or wordlist")
        return mnemo.to_seed(normalized, passphrase="")
    if seed:
        return seed.encode("utf-8")
    raise ValueError("Either mnemonic or seed must be provided")


def derive_root_pubkey_hex(seed_bytes: bytes) -> str:
    """Derive the master BIP32 root public key (33-byte compressed hex).

    Matches CDK v0.18.0 `root_pubkey(seed)` used by `config init --existing-mint`
    to verify `kv_store` mint_info identity against the configured signer.
    """
    bip32 = BIP32.from_seed(seed_bytes)
    return PublicKey(bip32.get_pubkey_from_path("m")).format(compressed=True).hex()


def derive_keyset_pubkeys(
    seed_bytes: bytes, derivation_path: str, amounts: List[int]
) -> Dict[int, bytes]:
    """Derive compressed pubkeys per amount for a Nutshell/CDK BIP32 keyset."""
    bip32 = BIP32.from_seed(seed_bytes)
    pubkeys: Dict[int, bytes] = {}
    for idx, amount in enumerate(amounts):
        priv_bytes = bip32.get_privkey_from_path(f"{derivation_path}/{idx}'")
        pubkeys[amount] = PrivateKey(priv_bytes).public_key.format(compressed=True)
    return pubkeys


def derive_keyset_id_v1(pubkeys: Dict[int, bytes]) -> str:
    """Compute NUT-02 v1 keyset ID (`00` + first 14 hex chars of SHA-256)."""
    concat = b"".join(pubkeys[a] for a in sorted(pubkeys))
    return f"00{hashlib.sha256(concat).hexdigest()[:14]}"


def derive_keyset_id_v2(
    pubkeys: Dict[int, bytes],
    unit: str,
    input_fee_ppk: int = 0,
    final_expiry: Optional[int] = None,
) -> str:
    """Compute NUT-02 v2 keyset ID (`01` + 64 hex chars of SHA-256)."""
    parts = [f"{a}:{pubkeys[a].hex()}".encode("utf-8") for a in sorted(pubkeys)]
    payload = b",".join(parts) + f"|unit:{unit.lower()}".encode("utf-8")
    if input_fee_ppk > 0:
        payload += f"|input_fee_ppk:{input_fee_ppk}".encode("utf-8")
    if final_expiry is not None:
        payload += f"|final_expiry:{final_expiry}".encode("utf-8")
    return f"01{hashlib.sha256(payload).hexdigest()}"


def verify_keyset_id_from_pubkeys(
    *,
    keyset_id: str,
    pubkeys: Dict[int, bytes],
    unit: str,
    input_fee_ppk: int = 0,
    final_expiry: Optional[int] = None,
) -> Tuple[bool, str]:
    """Re-hash pubkeys according to NUT-02 v1/v2 and compare to advertised keyset_id."""
    if keyset_id.startswith("00") and len(keyset_id) == 16:
        expected = derive_keyset_id_v1(pubkeys)
        return expected.lower() == keyset_id.lower(), expected
    if keyset_id.startswith("01") and len(keyset_id) in (16, 66):
        full_expected = derive_keyset_id_v2(
            pubkeys, unit=unit, input_fee_ppk=input_fee_ppk, final_expiry=final_expiry
        )
        expected = full_expected[: len(keyset_id)]
        return expected.lower() == keyset_id.lower(), expected
    return False, ""
