#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A secret given to this suite does not come out of it (2026-11-28).

The suite is a corpus: its vectors are signed with a test key published on purpose (README, "test private key
0x4646…4646") or taken from public transactions, and no tool reads a key, a password or a token. Counted with grep on
v1.6.0 (fefca87), the inputs are:

  argv     the RPC URL of tools/genera_vettori_onchain.py --verifica / --raccogli, which may hold a provider's API key
           (path or query) or a password (user:password@); transaction hashes; file paths and flags of the other tools
  env      X402_TS_ENV and X402_PY (paths) read by tools/run_sdk_adapters.py and tools/test_sdk_adapters.py, X402_TS_ENV
           by tools/adapters/typescript/adapter.mjs; urllib reads the proxy variables (http_proxy, https_proxy); the
           whole environment is passed to the children that run this repository's own code, and was passed to the
           SDK adapters, which run third-party code
  files    vectors/, schema/, audit/, manifest.json: public data
  network  tools/genera_vettori_onchain.py only (JSON-RPC to the URL given)

A canary goes into each input that can hold a secret (the RPC URL: a key in its path or query, user information,
a text that is not an RPC URL, a node that repeats it; the environment; a proxy variable)
and is searched in everything that comes out: standard output and error, every file of the copy of the suite the tool
ran in, the host names resolved and the addresses connected to (an audit hook), the environment and argv of the
adapters' processes. Searched raw and in hex, HEX, decimal, base64 and base64url at each of the three offsets.
Positive control: the search finds each form, and a producer that leaks is found. On v1.6.0 the tests marked
"fails on 1.6.0" fail (CHANGELOG, 1.6.1). The other tests fix the census: which variables are read, where the
network is opened, which private key the code holds.
"""
import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "lib"))
sys.path.insert(0, os.path.join(BASE, "tools"))
from eip712 import keccak256  # noqa: E402
import run_sdk_adapters as R  # noqa: E402

APIKEY = base64.b32encode(hashlib.sha256(b"x402-signature-vectors canary api key").digest()).decode()[:32].lower()
PASSWORD = "Pw" + base64.urlsafe_b64encode(hashlib.sha256(b"x402 canary password").digest()).decode()[:30]
ENVTOKEN = "ghp_" + base64.b32encode(hashlib.sha256(b"x402 canary env token").digest()).decode()[:36]  # gitleaks form
CANARIES = (APIKEY.encode(), PASSWORD.encode(), ENVTOKEN.encode())
SOURCES = json.load(open(os.path.join(BASE, "audit", "onchain_sources.json"), encoding="utf-8"))
HASHES = [t["hash"] for t in SOURCES["transactions"]]
TOOL = os.path.join("tools", "genera_vettori_onchain.py")
# runs a tool with an audit hook that writes every host resolved and every address connected to
HOOK = ("import runpy, sys\n"
        "log = open(sys.argv[1], 'a', encoding='utf-8')\n"
        "def hook(ev, args):\n"
        "    if ev in ('socket.getaddrinfo', 'socket.connect', 'socket.gethostbyname'):\n"
        "        log.write(ev + ' ' + repr(args) + '\\n'); log.flush()\n"
        "sys.addaudithook(hook)\n"
        "sys.argv = sys.argv[2:]\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n")


def forms(secret):
    out = {"raw": secret, "hex": secret.hex().encode(), "HEX": secret.hex().upper().encode(),
           "decimal": str(int.from_bytes(secret, "big")).encode()}
    for k in range(3):          # base64 of the secret inside a longer text: what depends on the secret alone, at each offset
        whole = base64.b64encode(b"\0" * k + secret + b"\0" * ((3 - (k + len(secret)) % 3) % 3))
        part = whole[(k * 8 + 5) // 6:(k + len(secret)) * 8 // 6]
        out["base64+%d" % k], out["base64url+%d" % k] = part, part.replace(b"+", b"-").replace(b"/", b"_")
    return out


def found(secret, *outputs):
    blob = b"\n".join(o if isinstance(o, bytes) else str(o).encode("utf-8", "surrogatepass") for o in outputs)
    blob += b"\n" + blob.replace(b"\\/", b"/")      # JSON may escape the slash of base64
    return sorted(n for n, f in forms(secret).items() if f in blob)


def _abi_string(text):
    b = text.encode()
    return "0x" + (32).to_bytes(32, "big").hex() + len(b).to_bytes(32, "big").hex() + b.ljust(-(-len(b) // 32) * 32, b"\0").hex()


SEL = {"0x" + keccak256(b"name()")[:4].hex(): _abi_string(SOURCES["domain"]["name"]),
       "0x" + keccak256(b"version()")[:4].hex(): _abi_string(SOURCES["domain"]["version"]),
       "0x" + keccak256(b"DOMAIN_SEPARATOR()")[:4].hex(): SOURCES["domain_separator_onchain"]}
TXS = {t["hash"]: t for t in SOURCES["transactions"]}


class Node(http.server.BaseHTTPRequestHandler):
    """A node that answers from audit/onchain_sources.json; with echo "error", an error that repeats the path asked;
    with echo "http", HTTP 401 with that path in the reason phrase;
    with echo "code", an error whose code is the last part of that path as a decimal number; with echo "reply", a
    transaction whose block number is that path."""
    echo = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["content-length"])))
        m, p = q["method"], q["params"]
        if self.echo == "error":
            out = {"error": {"code": -32000, "message": "invalid API key in " + self.path}}
        elif self.echo == "http":
            self.send_response(401, "invalid API key in " + self.path)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        elif self.echo == "code":
            out = {"error": {"code": int.from_bytes(self.path.rsplit("/", 1)[1].encode(), "big"), "message": "x"}}
        elif m == "eth_call":
            out = {"result": SEL[p[0]["data"]]}
        elif m == "eth_chainId":
            out = {"result": hex(SOURCES["chain_id"])}
        elif m == "eth_getTransactionByHash":
            t = TXS[p[0]]
            out = {"result": {"blockNumber": self.path if self.echo == "reply" else hex(t["block"]), "from": t["from"], "to": t["to"], "input": t["input"]}}
        else:
            out = {"result": {"status": hex(TXS[p[0]]["status"])}}
        body = json.dumps(dict(out, jsonrpc="2.0", id=q["id"])).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="x402sec-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.copy = os.path.join(self.d, "suite")
        shutil.copytree(BASE, self.copy, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__"))
        self.log = os.path.join(self.d, "net.log")
        open(self.log, "w", encoding="utf-8", newline="\n").close()

    def node(self, echo=None):
        srv = http.server.HTTPServer(("127.0.0.1", 0), type("N", (Node,), {"echo": echo}))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def run_tool(self, *argv, env=None):
        e = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH",) and not k.lower().endswith("_proxy")}
        e.update(env or {}, X402_CANARY_TOKEN=ENVTOKEN, no_proxy="")
        p = subprocess.run([sys.executable, "-B", "-c", HOOK, self.log, os.path.join(self.copy, TOOL), *argv],
                           capture_output=True, timeout=120, cwd=self.copy, env=e)
        return p

    def outputs(self, p):
        files = []
        for base, _, names in os.walk(self.copy):
            for n in names:
                with open(os.path.join(base, n), "rb") as f:
                    files.append(f.read())
        with open(self.log, "rb") as f:
            net = f.read()
        return [p.stdout, p.stderr, net] + files

    def none(self, what, *outputs):
        for c in CANARIES:
            self.assertEqual(found(c, *outputs), [], "%s: %s" % (what, c[:6]))

    def net(self):
        with open(self.log, encoding="utf-8") as f:
            return f.read()


class TheSearchFinds(Base):
    """Positive control of the search, and of a producer that leaks."""

    def test_every_form(self):
        s = PASSWORD.encode()
        for name, text in (("raw", b"x" + s + b"y"), ("hex", b'"' + s.hex().encode()), ("HEX", s.hex().upper().encode()),
                           ("decimal", str(int.from_bytes(s, "big")).encode()), ("base64+0", base64.b64encode(s)),
                           ("base64+1", base64.b64encode(b"{" + s + b"}")), ("base64+2", base64.b64encode(b'{"' + s)),
                           ("base64url+0", base64.urlsafe_b64encode(s)), ("base64url+1", base64.urlsafe_b64encode(b"a" + s)),
                           ("base64url+2", base64.urlsafe_b64encode(b"ab" + s + b"c"))):
            self.assertIn(name, found(s, text), name)
        self.assertEqual(found(s, b"nothing", hashlib.sha256(s).hexdigest()), [])

    def test_a_producer_that_leaks_is_found(self):
        # the tool itself, made to print its argv first: the canary in the URL is found in its output
        path = os.path.join(self.copy, TOOL)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text.replace("\nimport sys\n", "\nimport sys\nprint(sys.argv)\n", 1))
        p = self.run_tool("--confronta", "http://127.0.0.1:1/v2/" + APIKEY)
        with self.assertRaises(AssertionError):
            self.none("a leak", *self.outputs(p))
        with open(os.path.join(self.copy, "leak.txt"), "wb") as f:
            f.write(base64.b64encode(b"ab" + ENVTOKEN.encode()))
        with self.assertRaises(AssertionError):
            self.none("a leak in a file", *self.outputs(subprocess.CompletedProcess([], 0, b"", b"")))

    def test_the_hook_sees_the_network(self):
        port = self.node()
        p = self.run_tool("--verifica", "http://127.0.0.1:%d/" % port)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("127.0.0.1", self.net())


class RpcUrl(Base):
    def test_a_key_in_the_path_or_the_query_goes_to_the_node_only(self):
        for url in ("http://127.0.0.1:%d/v2/" + APIKEY, "http://127.0.0.1:%d/?apikey=" + APIKEY,
                    "http://127.0.0.1:%d/" + PASSWORD + "#x"):
            port = self.node()
            for argv in (["--verifica", url % port], ["--raccogli", url % port] + HASHES):
                p = self.run_tool(*argv)
                self.assertEqual(p.returncode, 0, (argv[0], p.stderr[-300:]))
                self.none(argv[0], *self.outputs(p))
            with open(os.path.join(self.copy, "audit", "onchain_sources.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f), SOURCES)

    def test_user_information_is_refused_before_the_network(self):
        """fails on 1.6.0: urllib resolves "u:password@127.0.0.1" as a host name, so the password goes to DNS."""
        port = self.node()
        for url, pw in [(u, pw) for pw in (PASSWORD, APIKEY) for u in
                        ("http://u:%s@127.0.0.1:%d/", "http://%s@127.0.0.1:%d/", "https://u:%s@127.0.0.1:%d/",
                         "http://%s:@127.0.0.1:%d/")]:     # APIKEY: letters and digits only, a host name's alphabet
            for argv in (["--verifica"], ["--raccogli"]):
                p = self.run_tool(*argv, url % (pw, port), *HASHES)
                self.assertEqual(p.returncode, 2, (url, p.stderr[-300:]))
                self.assertEqual(self.net(), "", url)
                self.none(url, *self.outputs(p))

    def test_a_text_that_is_not_an_rpc_url(self):
        """fails on 1.6.0: "unknown url type: '<the text>'" repeated the key given where the URL goes."""
        for url in (APIKEY, "htp://127.0.0.1:1/v2/" + APIKEY, "http://[" + APIKEY + "/", "http://[" + APIKEY + "]/", "http://[1:2:3]/" + APIKEY,
                    "http://127.0.0.1:99999/" + APIKEY, "http://127.0.0.1:1/ " + APIKEY, "HTTP://127.0.0.1:1/" + APIKEY,
                    "http://127.0.0.1:1\\" + APIKEY, "http://127.0.0.1:0/" + APIKEY, "file:///" + APIKEY,
                    "http://127.0.0.1:1/" + APIKEY + "é"):
            p = self.run_tool("--verifica", url)
            self.assertEqual(p.returncode, 2, (url, p.stderr[-300:]))
            self.assertEqual(self.net(), "", url)
            self.assertNotIn(b"Traceback", p.stderr)
            self.assertIn(b"RPC: an http:// or https:// URL", p.stderr, url)
            self.none(url, *self.outputs(p))

    def test_an_error_of_the_node_that_repeats_the_url(self):
        """fails on 1.6.0: the node's error was printed whole."""
        port = self.node(echo="error")
        p = self.run_tool("--verifica", "http://127.0.0.1:%d/v2/%s" % (port, APIKEY))
        self.assertEqual(p.returncode, 2, p.stderr[-300:])
        self.assertIn(b"code -32000", p.stderr)
        self.none("echo", *self.outputs(p))
        port = self.node(echo="code")           # the key as the error code, in decimal: a code past six digits is not shown
        p = self.run_tool("--verifica", "http://127.0.0.1:%d/v2/%s" % (port, APIKEY))
        self.assertEqual(p.returncode, 2, p.stderr[-300:])
        self.assertEqual(p.stderr.strip(), b"eth_call: the node answered an error")
        self.none("echo in the code", *self.outputs(p))
        port = self.node(echo="http")           # the key in the reason phrase of an HTTP error, warnings on (3.14: an
        p = self.run_tool("--verifica", "http://127.0.0.1:%d/v2/%s" % (port, APIKEY),      # HTTPError left open warns)
                          env={"PYTHONWARNINGS": "default"})
        self.assertEqual(p.returncode, 2, p.stderr[-300:])
        self.assertIn(b"RPC: HTTPError 401", p.stderr)
        self.none("echo in the reason phrase", *self.outputs(p))

    def test_a_reply_of_the_node_that_repeats_the_url(self):
        """fails on 1.6.0: int() of the block number repeated the reply in the ValueError."""
        port = self.node(echo="reply")
        p = self.run_tool("--verifica", "http://127.0.0.1:%d/v2/%s" % (port, APIKEY))
        self.assertEqual(p.returncode, 2, p.stderr[-300:])
        self.assertIn(b"RPC: ValueError", p.stderr)
        self.none("reply", *self.outputs(p))

    def test_a_node_that_cannot_be_reached(self):
        """fails on 1.6.0: a traceback, exit 1 (the canary was not in it)."""
        port = self.node()
        self.addCleanup(lambda: None)
        s = __import__("socket").socket()
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
        s.close()
        for url, env in (("http://127.0.0.1:%d/v2/%s" % (closed, APIKEY), None),
                         ("http://127.0.0.1:%d/v2/%s" % (port, APIKEY),
                          {"http_proxy": "http://u:%s@127.0.0.1:%d" % (PASSWORD, closed)})):
            p = self.run_tool("--verifica", url, env=env)
            self.assertEqual(p.returncode, 2, p.stderr[-300:])
            self.assertNotIn(b"Traceback", p.stderr)
            self.none(url, *self.outputs(p))

    def test_the_url_missing(self):
        """fails on 1.6.0: an IndexError traceback."""
        for flag in ("--verifica", "--raccogli"):
            p = self.run_tool(flag)
            self.assertEqual(p.returncode, 2, p.stderr[-300:])
            self.assertNotIn(b"Traceback", p.stderr)


class Adapters(unittest.TestCase):
    def test_the_sdk_processes_get_no_secret_of_the_environment(self):
        """fails on 1.6.0: the whole environment went to the third-party SDK code."""
        seen = []

        def run(cmd, **k):
            seen.append((cmd, k.get("env")))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.dict(os.environ, {"X402_CANARY_TOKEN": ENVTOKEN, "GITHUB_TOKEN": ENVTOKEN,
                                          "PYTHONPATH": ENVTOKEN}), \
                mock.patch.object(R, "subprocess", types.SimpleNamespace(run=run)):
            R.run_adapter("typescript", "typed-data", ["v.json"], ts_env="tools/adapters/typescript")
            R.run_adapter("python", "typed-data", ["v.json"], py=sys.executable)
        self.assertEqual(len(seen), 2)
        self.assertEqual(R.ENV_ADAPTER, ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"))
        for cmd, env in seen:
            self.assertIsInstance(env, dict)       # None would mean the whole environment
            self.assertLessEqual(set(env), set(R.ENV_ADAPTER) | {"X402_TS_ENV", "PYTHONIOENCODING"})   # a constant
            self.assertEqual(found(ENVTOKEN.encode(), *cmd, *env, *env.values()), [], cmd[0])
        self.assertEqual(seen[0][1]["X402_TS_ENV"], "tools/adapters/typescript")
        if "PATH" in os.environ:
            self.assertEqual(seen[0][1]["PATH"], os.environ["PATH"])


def _code():
    """Every file of code of the repository, by its path relative to it (the tracked files when git is there)."""
    try:
        names = subprocess.run(["git", "ls-files"], cwd=BASE, capture_output=True, text=True, timeout=60, encoding="utf-8").stdout.split()
    except OSError:
        names = []
    if not names:
        names = [os.path.relpath(os.path.join(b, n), BASE) for b, _, ns in os.walk(BASE) if ".git" not in b
                 and "node_modules" not in b for n in ns]
    out = {}
    for n in names:
        n = n.replace(os.sep, "/")
        if n.endswith((".py", ".mjs", ".js")) and n != "tools/test_secrets.py" and not n.startswith(".") \
                and "node_modules" not in n:
            with open(os.path.join(BASE, n), encoding="utf-8") as f:
                out[n] = f.read()
    return out


class Census(unittest.TestCase):
    """The census of the inputs, fixed: a new place that reads a secret must come with its canary here."""

    def setUp(self):
        self.code = _code()
        self.assertIn("verify.py", self.code)
        self.assertGreater(len(self.code), 25)

    def test_the_variables_read(self):
        names = set()
        for n, t in self.code.items():
            names |= set(re.findall(r"os\.environ\.get\(\s*[\"']([^\"']+)", t))
            names |= set(re.findall(r"os\.environ\[\s*[\"']([^\"']+)", t))
            names |= set(re.findall(r"getenv\(\s*[\"']([^\"']+)", t))
            names |= set(re.findall(r"process\.env\.([A-Za-z_0-9]+)", t))
            self.assertNotRegex(t, r"getenv\(\s*[^\"'\s]|os\.environ\.get\(\s*[^\"'\s]|process\.env\[", n)
        # 1.7.0: X402_KECCAK_BACKEND and X402_SECP256K1_BACKEND choose the Keccak and secp256k1 code of lib/ (python,
        # openssl, pycryptodome, coincurve): compared with fixed names, never printed, never a secret.
        self.assertEqual(names, {"X402_TS_ENV", "X402_PY", "X402_KECCAK_BACKEND", "X402_SECP256K1_BACKEND"})

    def test_who_passes_the_environment_on(self):
        """fails on 1.6.0: tools/run_sdk_adapters.py passed it on to the SDK adapters."""
        # children that run this repository's own code; the SDK adapters get adapter_env()
        who = {n for n, t in self.code.items() if re.search(r"os\.environ\.items\(\)|\*\*os\.environ|dict\(os\.environ", t)}
        # test_sdk_versions.py: mock.patch.dict(os.environ) for main() in-process; its children get adapter_env()
        # or are a planted venv's interpreter running the standard library
        self.assertEqual(who, {"tools/fuzz_runner.py", "tools/positive_control.py", "tools/test_runner_compares.py",
                               "tools/test_check_manifest.py", "tools/test_runner_schema.py",   # + PYTHONIOENCODING
                               "tools/test_sdk_versions.py",
                               "tools/test_fast_paths.py"})   # + PYTHONIOENCODING: verify.py of a copy of this repository
        self.assertNotRegex(self.code["tools/run_sdk_adapters.py"].split("def run_adapter")[1].split("\ndef ")[0],
                            r"os\.environ")

    def test_the_network_is_opened_in_one_place(self):
        net = {n for n, t in self.code.items()
               if re.search(r"\burllib\b|\bhttp\.client\b|\bimport socket\b|\brequests\b|\bfetch\(|node:https?|node:net", t)}
        self.assertEqual(net, {"tools/genera_vettori_onchain.py"})

    def test_the_only_private_key_is_the_published_test_key(self):
        keys = set()
        for n, t in self.code.items():
            for m in re.finditer(r"(\w*(?:CHIAVE|KEY|PRIV|priv|SECRET|SEED)\w*)\s*=\s*(0x[0-9a-fA-F]{64})\b", t):
                keys.add(int(m.group(2), 16))
        self.assertEqual(keys, {int("46" * 32, 16)})
        with open(os.path.join(BASE, "README.md"), encoding="utf-8") as f:
            self.assertIn("test private key  0x4646…4646   (published on purpose", f.read())


if __name__ == "__main__":
    unittest.main()
