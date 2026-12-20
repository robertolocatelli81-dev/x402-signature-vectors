#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""tools/check_spec_vectors.py must fail on planted defects: a published value changed, the same signature with a
high s (still recovering the payer), and a recovery that gives the payer for every message; its checks are a closed
list, and every one of them is made to fail by a plant of its own (a check dropped or always true is caught). Exit 0
when each planted defect is caught and the real values pass."""
import contextlib
import importlib.util
import io
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load():
    spec = importlib.util.spec_from_file_location("check_spec_vectors",
                                                  os.path.join(BASE, "tools", "check_spec_vectors.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NAMES = [
    "transaction-proof requestHash", "transaction-proof requestHash of the other URL",
    "transaction-proof EIP-191 message hash", "transaction-proof signature low-s", "transaction-proof ecrecover = payer",
    "transaction-proof: the other URL's requestHash recovers another address", "casper domain type hash",
    "casper TokenPermissions type hash", "casper Witness type hash", "casper PermitWitnessTransferFrom type hash",
    "casper witness hash", "casper struct hash", "casper digest", "casper: another nonce gives another digest",
    "casper secp256k1 signature over SHA-256 of the digest recovers the public key",
    "casper: the same signature over the digest itself does not",
    "casper: the signature over the digest itself recovers the public key over the digest",
    "lnbtc requestHash", "lnbtc requestHash of the other URL", "lnbtc invoice bech32 checksum",
    "lnbtc invoice created 1700000000, expiry 300", "lnbtc invoice description hash = requestHash",
    "lnbtc invoice signature low-s", "lnbtc invoice signature recovers payTo",
    "lnbtc: another description hash recovers another key"]


def _flip(h: str) -> str:
    return h[:-1] + ("0" if h[-1] != "0" else "1")


def _plants(mod) -> list:
    """(the check that must fail, how to break its published value or its computation) for every check."""
    def setter(name, value):
        return lambda m: setattr(m, name, value(getattr(m, name)))
    hi = mod.bolt11(mod.LN_INVOICE)
    high_s = mod.S.N - int.from_bytes(hi["rs"][32:], "big")
    return [
        (NAMES[0], setter("TP_REQUEST_HASH", _flip)), (NAMES[1], setter("TP_OTHER_URL_HASH", _flip)),
        (NAMES[2], setter("TP_MESSAGE_HASH", _flip)), (NAMES[4], setter("TP_PAYER", _flip)),
        (NAMES[6], setter("CA_DOMAIN_TYPEHASH", _flip)), (NAMES[7], setter("CA_TOKEN_PERMISSIONS_TYPEHASH", _flip)),
        (NAMES[8], setter("CA_WITNESS_TYPEHASH", _flip)), (NAMES[9], setter("CA_PERMIT_TYPEHASH", _flip)),
        (NAMES[10], setter("CA_WITNESS_HASH", _flip)), (NAMES[11], setter("CA_STRUCT_HASH", _flip)),
        (NAMES[12], setter("CA_DIGEST", _flip)),
        (NAMES[13], lambda m: setattr(m, "casper_digest", (lambda f: lambda nonce=7: f(7))(m.casper_digest))),
        (NAMES[14], setter("CA_SECP_PUBLIC_KEY", lambda v: v[:2] + ("03" if v[2:4] == "02" else "02") + v[4:])),
        (NAMES[15], setter("CA_SECP_SIGNATURE", lambda v: mod.CA_SECP_OVER_DIGEST)),
        (NAMES[16], setter("CA_SECP_OVER_DIGEST", _flip)),
        (NAMES[17], setter("LN_REQUEST_HASH", _flip)), (NAMES[18], setter("LN_OTHER_URL_HASH", _flip)),
        (NAMES[19], setter("LN_INVOICE", lambda v: v[:-1] + ("q" if v[-1] != "q" else "p"))),
        (NAMES[20], setter("LN_EXPIRY", lambda v: v + 1)),
        (NAMES[21], lambda m: setattr(m, "bolt11", (lambda f: lambda s: {**f(s), "description_hash": "00" * 32})(
            m.bolt11))),
        (NAMES[22], lambda m: setattr(m, "bolt11", (lambda f: lambda s: {**f(s), "rs": hi["rs"][:32] + high_s.to_bytes(
            32, "big"), "rec": hi["rec"] ^ 1})(m.bolt11))),
        (NAMES[23], setter("LN_PAY_TO", _flip)),
        (NAMES[24], lambda m: setattr(m, "ln_recovered", lambda *a: m.LN_PAY_TO)),
        (NAMES[24], lambda m: setattr(m, "_words", (lambda f: lambda b: f(b[::-1]))(m._words))),
    ]


def failing(mod) -> set:
    return {name for name, ok in mod.checks() if not ok}


def main() -> int:
    errors = []
    mod = load()
    if failing(mod):
        errors.append(f"the real values fail: {sorted(failing(mod))}")
    with contextlib.redirect_stdout(io.StringIO()):
        if mod.main() != 0:
            errors.append("main() is not 0 on the real values")

    mod = load()
    mod.CA_DIGEST = mod.CA_DIGEST[:-1] + ("0" if mod.CA_DIGEST[-1] != "0" else "1")
    with contextlib.redirect_stdout(io.StringIO()):
        if mod.main() != 1:
            errors.append("a changed digest does not make main() 1")

    mod = load()                                 # (r, n - s) with v flipped: the same payer, s above n/2
    sig = bytes.fromhex(mod.TP_SIGNATURE)
    s = mod.S.N - int.from_bytes(sig[32:64], "big")
    mod.TP_SIGNATURE = (sig[:32] + s.to_bytes(32, "big") + bytes([55 - sig[64]])).hex()
    if mod.tp_recovered(mod.TP_BINDING) != mod.TP_PAYER:
        errors.append("planted high-s signature does not recover the payer (the plant is wrong)")
    if failing(mod) != {"transaction-proof signature low-s"}:
        errors.append(f"high s: expected only the low-s check to fail, got {sorted(failing(mod))}")

    mod = load()
    mod.tp_recovered = lambda binding: mod.TP_PAYER
    if "transaction-proof: the other URL's requestHash recovers another address" not in failing(mod):
        errors.append("a recovery that always gives the payer is not caught")

    mod = load()
    if [n for n, _ in mod.checks()] != NAMES:
        errors.append("the checks are not the closed list NAMES (one dropped, renamed or added)")
    caught = set()
    for name, plant in _plants(load()):
        mod = load()
        plant(mod)
        got = failing(mod)
        if name not in got:
            errors.append(f"plant for {name!r} not caught: failing {sorted(got)}")
        caught |= got
    if set(NAMES) - caught - {NAMES[3], NAMES[5]}:          # those two have their own plants above
        errors.append(f"checks no plant makes fail: {sorted(set(NAMES) - caught)}")

    for e in errors:
        print("FAIL " + e)
    print("check_spec_vectors: " + ("planted defects caught" if not errors else f"{len(errors)} failures"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
