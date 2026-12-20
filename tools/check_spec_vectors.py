#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The three signature test vectors the x402 specifications publish outside EIP-712 over an EVM domain, recomputed
with lib/ (stdlib only) at every run. The values below are copied from x402-foundation/x402 at 26119fd (SOURCES.json),
Apache-2.0 (NOTICE):

- specs/schemes/exact/scheme_exact_evm.md, "Test Vector" of `transaction-proof`: the SHA-256 request hash of the
  binding object (and of the other URL), the EIP-191 `personal_sign` hash of the binding bytes, and the signature
  that recovers the declared payer; with the other URL's request hash it must recover another address.
- specs/schemes/upto/scheme_upto_casper.md, "Golden vector": the four type hashes, the witness hash, the struct hash
  and the digest of an EIP-712 message over a Casper domain (`chain_name`, `contract_package_hash`) whose addresses
  are 33-byte Casper values hashed as keccak256(tag || hash), tag 0x00 an account and 0x01 a contract; the
  secp256k1 signature recovers the published public key over SHA-256 of the digest (Casper's `crypto::sign`) and not
  over the digest itself, which the document's "digest straight to ECDSA" signature does. The ed25519 signature and
  the account hashes are not checked here: lib/ has no ed25519 and no BLAKE2b account hash.
- specs/schemes/exact/scheme_exact_lnbtc.md, the example challenge ("a test vector, not a reusable challenge") and
  "Request Binding Test Vectors", HTTP: the SHA-256 request hash of the canonical description (and of article B), and
  the BOLT11 invoice signed with the test key 1: bech32 checksum, creation time 1700000000, expiry 300
  (= maxTimeoutSeconds), description hash = the request hash, low s, and the signature recovers `payTo`; with
  article B's hash as description hash it recovers another key.

These are checks of the specification's own examples, not vectors of this suite: an implementation is not asked to
pass them (SPEC.md, introduction: the signature layer of `exact` on EVM only).
Exit 0 when every value matches, 1 otherwise.
"""
import hashlib
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "lib"))
import secp256k1 as S                                          # noqa: E402
from eip712 import keccak256                                   # noqa: E402

# ── scheme_exact_evm.md, Test Vector (transaction-proof, signature mode) ─────────────────────────────────────────
TP_REQUEST = (b'{"bodyHash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",'
              b'"domain":"x402:exact:transaction-proof:http:1","headers":[],"method":"GET",'
              b'"url":"https://api.example.com/premium-data"}')
TP_REQUEST_HASH = "0728d95cc572f28747725dbbb951cb49139051c4599e6e7dd3ddcd5d98488fa1"
TP_OTHER_URL_HASH = "f2ddfb087d8bbc95f0a3e29af93e4f44628ac956a5d5819591619611a5b0ed9e"
TP_BINDING = (b'{"amount":"10000","asset":"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",'
              b'"domain":"x402:exact:transaction-proof:1","network":"eip155:8453",'
              b'"payTo":"0x209693bc6afc0c5328ba36faf03c514ef312287c",'
              b'"payer":"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",'
              b'"requestHash":"0728d95cc572f28747725dbbb951cb49139051c4599e6e7dd3ddcd5d98488fa1",'
              b'"transactionId":"0x260fedcc6061979671aac8f3542d87e11cc9f666acc9de4e529d63a49fc3c1a2"}')
TP_MESSAGE_HASH = "105958a42bd6ede82d1114fc410cafcc734fb9089431b039871935c22ca6293d"
TP_SIGNATURE = ("c889fd082e05463d6e184e38790196230877389153b2d37eb8f52fde07c6fa3a"
                "40161fa4a3e4f884a35a16737e91c9c3fc52c2057d143bbdedfe1b325b49fde31b")
TP_PAYER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"

# ── scheme_upto_casper.md, Golden vector ─────────────────────────────────────────────────────────────────────────
CA_DOMAIN_TYPE = b"EIP712Domain(string name,string version,string chain_name,bytes32 contract_package_hash)"
CA_DOMAIN_TYPEHASH = "e20dd13933eeb9d6099b53d5ffd59cfd50fe774983038681a378371664fad4fb"
CA_TOKEN_PERMISSIONS = b"TokenPermissions(address token,uint256 amount)"
CA_TOKEN_PERMISSIONS_TYPEHASH = "618358ac3db8dc274f0cd8829da7e234bd48cd73c4a740aede1adec9846d06a1"
CA_WITNESS = b"Witness(address to,address facilitator,uint256 validAfter)"
CA_WITNESS_TYPEHASH = "d4171c445a74218b01d4fd8af34ff1106580ea1e36ff837e64484bfaa2253b75"
CA_PERMIT = (b"PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,"
             b"Witness witness)" + CA_TOKEN_PERMISSIONS + CA_WITNESS)
CA_PERMIT_TYPEHASH = "51dff6974ad4388c499e7fcfe838d2bd767162553a144098ce20ea661d70c2ee"
CA_WITNESS_HASH = "6790d321a629f19074b1be4cf6c0aff3766d2bf073182613d014f4bcbdf5f420"
CA_STRUCT_HASH = "f5cad14e4e8ceadccbdbdb21f495f8f9ae1701a8266cf71c72338fff424ed09c"
CA_DIGEST = "b6bad959ddbf464b12434bacd0c2edc30c4282d2f352a14fb9b12ae803ff48bd"
CA_SECP_PUBLIC_KEY = "02031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"   # tag 02 + compressed
CA_SECP_SIGNATURE = ("027dbca1dcd78e78c433524ccf27302b243be01e4a53892472d50a1f8f19a1d99f"
                     "111e95b2b8ea629713d4132b212829bc625134f8da23b9d12901dc6a5dcaca1b")   # tag 02 + r || s
CA_SECP_OVER_DIGEST = ("02ac297179bb02d49ac1921fe1f8c83b6613299c1680d4d861c68a874ab4e88ed7"
                       "192dbe3a9d5217d4b935b9c4ecdd327448c3daa8805701e91035b0438ee15595")

# ── scheme_exact_lnbtc.md, the example challenge and Request Binding Test Vectors (HTTP) ───────────────────────────
LN_REQUEST = (b'{"bodyHash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",'
              b'"domain":"x402:exact:lnbtc:bolt11:http:1","headers":[],"method":"GET",'
              b'"url":"https://api.example.com/article/A"}')
LN_REQUEST_HASH = "0d6623f775e025501fa7f0a30b54da25aad62b6ccfe35c85da38016711e6c018"
LN_OTHER_URL_HASH = "4a99860f75eed1ea8178a5db488e044173bc570c8a6210f2c8590cdf8622d509"
LN_PAY_TO = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
LN_INVOICE = ("lnbc250n1pj48ugqpp54y3u9s8ylemsv8l3ewyzzu0klhujvuvmkl6llchq23vy8rzjsf0qsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3"
              "zyg3zyg3zyg3zyg3zygshp5p4nz8am4uqj4q8a87z3sk4x6yk4dv2mvel34epw68qqkwy0xcqvqxqzfvcqpjr4rx6ls6j5rpwknuea64"
              "evlk7yfx56wmqcer5eerekdsn9tlv6v4ex9mlz5dtm9qapl3svwlqcf7837dmjkru9z9w4h2rvm0md52w2sqxrwu5f")
LN_CREATED, LN_EXPIRY = 1700000000, 300
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _u256(n: int) -> bytes:
    return n.to_bytes(32, "big")


def casper_address(tag: int, h: bytes) -> bytes:
    """A 33-byte Casper Address encoded for EIP-712: keccak256(tag || hash)."""
    return keccak256(bytes([tag]) + h)


def casper_digest(nonce: int = 7) -> dict:
    account, contract = 0x00, 0x01
    witness = keccak256(keccak256(CA_WITNESS) + casper_address(account, b"\x55" * 32)
                        + casper_address(account, b"\x66" * 32) + _u256(900))
    permitted = keccak256(keccak256(CA_TOKEN_PERMISSIONS) + casper_address(contract, b"\x11" * 32) + _u256(500))
    struct = keccak256(keccak256(CA_PERMIT) + permitted + casper_address(contract, b"\x44" * 32) + _u256(nonce)
                       + _u256(1000) + witness)
    domain = keccak256(keccak256(CA_DOMAIN_TYPE) + keccak256(b"Permit2") + keccak256(b"1")
                       + keccak256(b"casper:casper-test") + b"\x33" * 32)
    return {"witness": witness.hex(), "struct": struct.hex(),
            "digest": keccak256(b"\x19\x01" + domain + struct).hex()}


def _compressed(pub) -> str:
    x, y = pub
    return ("03" if y & 1 else "02") + x.to_bytes(32, "big").hex()


def recovers(msg_hash: bytes, rs: bytes, compressed: str) -> bool:
    """True when (r, s) over msg_hash recovers `compressed` with some recovery id 0/1."""
    r, s = int.from_bytes(rs[:32], "big"), int.from_bytes(rs[32:64], "big")
    for rec in (0, 1):
        try:
            if _compressed(S.recover_public_key(msg_hash, r, s, rec)) == compressed:
                return True
        except ValueError:
            pass
    return False


def personal_sign_hash(message: bytes) -> bytes:
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(message)).encode() + message)


def tp_recovered(binding: bytes) -> str:
    sig = bytes.fromhex(TP_SIGNATURE)
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    return S.public_key_to_address(S.recover_public_key(personal_sign_hash(binding), r, s, v - 27), keccak256)


def _bech32_ok(hrp: str, words: list) -> bool:
    """BIP-173 checksum (BOLT11 uses bech32, not bech32m)."""
    c = 1
    for v in [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + words:
        top, c = c >> 25, (c & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            c ^= g if (top >> i) & 1 else 0
    return c == 1


def _bytes(words: list) -> bytes:
    """5-bit words to bytes, the last partial byte padded with zero bits (BOLT11 signs the data this way)."""
    n = 0
    for w in words:
        n = n << 5 | w
    pad = -5 * len(words) % 8
    return (n << pad).to_bytes((5 * len(words) + pad) // 8, "big")


def _words(b: bytes) -> list:
    """Bytes to 5-bit words, padded with zero bits (the inverse of _bytes)."""
    pad = -8 * len(b) % 5
    n, k = int.from_bytes(b, "big") << pad, (8 * len(b) + pad) // 5
    return [n >> 5 * (k - 1 - i) & 31 for i in range(k)]


def bolt11(invoice: str) -> dict:
    """The parts of a BOLT11 invoice this check needs; the signature is the last 104 words before the checksum."""
    i = invoice.rindex("1")
    hrp, words = invoice[:i], [_BECH32.index(c) for c in invoice[i + 1:]]
    data, sig = words[:-110], _bytes(words[-110:-6])
    tags, at, j = {}, {}, 7
    while j < len(data):
        n = data[j + 1] * 32 + data[j + 2]
        tags[_BECH32[data[j]]], at[_BECH32[data[j]]] = data[j + 3:j + 3 + n], j + 3
        j += 3 + n
    return {"hrp": hrp, "h_at": at["h"], "checksum": _bech32_ok(hrp, words), "data": data,
            "created": int.from_bytes(_bytes(data[:7]), "big") >> 5,
            "expiry": int.from_bytes(_bytes(tags["x"]), "big") >> (-5 * len(tags["x"]) % 8),
            "description_hash": _bytes(tags["h"])[:32].hex(), "rs": sig[:64], "rec": sig[64]}


def ln_recovered(hrp: str, data: list, rs: bytes, rec: int) -> str:
    r, s = int.from_bytes(rs[:32], "big"), int.from_bytes(rs[32:], "big")
    return _compressed(S.recover_public_key(hashlib.sha256(hrp.encode() + _bytes(data)).digest(), r, s, rec))


def checks() -> list:
    """(name, ok) for every published value."""
    out = []
    other = TP_REQUEST.replace(b"/premium-data", b"/other-data")
    out.append(("transaction-proof requestHash", hashlib.sha256(TP_REQUEST).hexdigest() == TP_REQUEST_HASH))
    out.append(("transaction-proof requestHash of the other URL",
                hashlib.sha256(other).hexdigest() == TP_OTHER_URL_HASH))
    out.append(("transaction-proof EIP-191 message hash", personal_sign_hash(TP_BINDING).hex() == TP_MESSAGE_HASH))
    sig = bytes.fromhex(TP_SIGNATURE)
    out.append(("transaction-proof signature low-s", int.from_bytes(sig[32:64], "big") <= S.N // 2))
    out.append(("transaction-proof ecrecover = payer", tp_recovered(TP_BINDING) == TP_PAYER))
    out.append(("transaction-proof: the other URL's requestHash recovers another address",
                tp_recovered(TP_BINDING.replace(TP_REQUEST_HASH.encode(), TP_OTHER_URL_HASH.encode())) != TP_PAYER))
    out.append(("casper domain type hash", keccak256(CA_DOMAIN_TYPE).hex() == CA_DOMAIN_TYPEHASH))
    out.append(("casper TokenPermissions type hash", keccak256(CA_TOKEN_PERMISSIONS).hex()
                == CA_TOKEN_PERMISSIONS_TYPEHASH))
    out.append(("casper Witness type hash", keccak256(CA_WITNESS).hex() == CA_WITNESS_TYPEHASH))
    out.append(("casper PermitWitnessTransferFrom type hash", keccak256(CA_PERMIT).hex() == CA_PERMIT_TYPEHASH))
    d = casper_digest()
    out.append(("casper witness hash", d["witness"] == CA_WITNESS_HASH))
    out.append(("casper struct hash", d["struct"] == CA_STRUCT_HASH))
    out.append(("casper digest", d["digest"] == CA_DIGEST))
    out.append(("casper: another nonce gives another digest", casper_digest(8)["digest"] != CA_DIGEST))
    digest = bytes.fromhex(CA_DIGEST)
    pub = CA_SECP_PUBLIC_KEY[2:]
    sig = bytes.fromhex(CA_SECP_SIGNATURE[2:])
    out.append(("casper secp256k1 signature over SHA-256 of the digest recovers the public key",
                recovers(hashlib.sha256(digest).digest(), sig, pub)))
    out.append(("casper: the same signature over the digest itself does not",
                not recovers(digest, sig, pub)))
    out.append(("casper: the signature over the digest itself recovers the public key over the digest",
                recovers(digest, bytes.fromhex(CA_SECP_OVER_DIGEST[2:]), pub)))
    out.append(("lnbtc requestHash", hashlib.sha256(LN_REQUEST).hexdigest() == LN_REQUEST_HASH))
    out.append(("lnbtc requestHash of the other URL",
                hashlib.sha256(LN_REQUEST.replace(b"/article/A", b"/article/B")).hexdigest() == LN_OTHER_URL_HASH))
    inv = bolt11(LN_INVOICE)
    out.append(("lnbtc invoice bech32 checksum", inv["checksum"]))
    out.append(("lnbtc invoice created 1700000000, expiry 300",
                (inv["created"], inv["expiry"]) == (LN_CREATED, LN_EXPIRY)))
    out.append(("lnbtc invoice description hash = requestHash", inv["description_hash"] == LN_REQUEST_HASH))
    out.append(("lnbtc invoice signature low-s", int.from_bytes(inv["rs"][32:], "big") <= S.N // 2))
    out.append(("lnbtc invoice signature recovers payTo", ln_recovered(inv["hrp"], inv["data"], inv["rs"], inv["rec"])
                == LN_PAY_TO))

    def with_hash(h: str) -> str:                                # the signed data with another `h` written in
        words = list(inv["data"])
        words[inv["h_at"]:inv["h_at"] + 52] = _words(bytes.fromhex(h))
        return ln_recovered(inv["hrp"], words, inv["rs"], inv["rec"])
    out.append(("lnbtc: another description hash recovers another key",       # its own hash rewritten: the same key
                with_hash(LN_REQUEST_HASH) == LN_PAY_TO and with_hash(LN_OTHER_URL_HASH) != LN_PAY_TO))
    return out


def main() -> int:
    res = checks()
    for name, ok in res:
        print(("ok    " if ok else "WRONG ") + name)
    bad = sum(1 for _, ok in res if not ok)
    print(f"{len(res) - bad} of {len(res)} values of the specification examples match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
