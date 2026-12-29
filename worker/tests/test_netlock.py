"""The network lock: what a command under it can reach, and what it cannot.

Run from the repository root:  python3 -m unittest discover -s worker/tests -v
Nothing leaves this machine: the "sites" are listeners on its own addresses.
"""
import asyncio
import errno
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import netlock  # noqa: E402
import test_repository_jobs  # noqa: E402, F401 - sets the environment the worker is imported with
import server  # noqa: E402


def own_address() -> str | None:
    """An address of this machine that is not loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return None


ADDRESS = own_address()
WORKS = netlock.problem() is None


def dns_answer(name: str, *addresses: str) -> bytes:
    """An answer as a server sends it: an alias first, names compressed."""
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    out = struct.pack("!HHHHHH", 7, 0x8180, 1, len(addresses) + 1, 0, 0) + question + struct.pack("!HH", 1, 1)
    out += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 6) + b"\x03cdn\xc0\x0c"
    for text in addresses:
        raw = ipaddress.ip_address(text).packed
        out += b"\x03cdn\xc0\x0c" + struct.pack("!HHIH", 1 if len(raw) == 4 else 28, 1, 60, len(raw)) + raw
    return out


class RelayTest(unittest.TestCase):
    def relay(self, **over):
        self.clock = 0.0
        return netlock.Relay({"allow": [{"host": "Shop.com", "ports": [443], **over}]}, None, lambda: self.clock)

    def test_reads_the_addresses_out_of_an_answer(self):
        name, found = netlock._answers(dns_answer("Shop.com", "93.184.216.34", "2606:2800::1"))
        self.assertEqual((name, [str(a) for a in found]), ("shop.com", ["93.184.216.34", "2606:2800::1"]))

    def test_an_answer_that_is_cut_off_opens_nothing_and_breaks_nothing(self):
        relay, whole = self.relay(), dns_answer("shop.com", "93.184.216.34")
        for size in range(len(whole)):
            asyncio.run(relay._heard(whole[:size]))
        self.assertEqual(relay._open, {})

    def test_only_a_listed_host_opens_addresses_and_only_public_ones(self):
        relay, public = self.relay(), netlock._address("93.184.216.34")
        self.assertEqual(relay.learn("shop.com", [public]), [(public, 443)])
        self.assertEqual(relay.learn("other.com", [public]), [])
        self.assertEqual(relay.learn("www.shop.com", [public]), [])
        inward = [netlock._address(a) for a in ("10.0.0.5", "169.254.169.254", "fd12::1", "127.0.0.1", "::ffff:10.0.0.5")]
        self.assertEqual(relay.learn("shop.com", inward), [])
        self.assertEqual(len(self.relay(internal=True).learn("shop.com", inward)), len(inward))

    def test_an_address_not_seen_for_long_is_closed(self):
        relay, address = self.relay(), netlock._address("93.184.216.34")
        relay.learn("shop.com", [address])
        self.clock = netlock.ADDRESS_LIFE - 1
        self.assertTrue(relay.fresh((address, 443)))
        self.clock += 1
        self.assertFalse(relay.fresh((address, 443)))


# Tries each way out and prints what came of it.
ATTEMPTS = r"""
import json, os, socket, subprocess, sys
address, listed, other, closed, outside = sys.argv[1], *map(int, sys.argv[2:])
def attempt(what):
    try:
        return what() or "ok"
    except OSError as exc:
        return exc.errno
def tcp(host, port):
    socket.create_connection((host, port), timeout=5).close()
def echo():
    with socket.create_connection((address, listed), timeout=5) as s:
        s.sendall(b"x" * 300000); s.shutdown(socket.SHUT_WR)
        got = 0
        while data := s.recv(65536): got += len(data)
        return got
def udp():
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("192.0.2.1", 9))
def own_server():
    with socket.create_server(("127.0.0.1", 0)) as s: tcp("127.0.0.1", s.getsockname()[1])
print(json.dumps({
    "listed": attempt(echo), "other port": attempt(lambda: tcp(address, other)), "closed port": attempt(lambda: tcp(address, closed)),
    "elsewhere": attempt(lambda: tcp("192.0.2.1", 443)), "elsewhere6": attempt(lambda: tcp("2001:db8::1", 443)), "udp": attempt(udp),
    "worker": attempt(lambda: tcp("127.0.0.1", other)), "own server": attempt(own_server),
    "outside network": subprocess.run(["nsenter", "-t", str(outside), "-n", "true"], capture_output=True).returncode,
    "uid": os.getuid(),
}))
"""


def echo_server(address: str) -> socket.socket:
    server_ = socket.create_server((address, 0))

    def serve():
        while True:
            try:
                peer, _ = server_.accept()
            except OSError:
                return
            with peer:
                try:
                    while data := peer.recv(65536):
                        peer.sendall(data)
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return server_


def gone(pid: int) -> bool:
    for _ in range(50):
        try:
            if Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                return True
        except OSError:
            return True
        time.sleep(0.1)
    return False


@unittest.skipUnless(WORKS and ADDRESS, "the lock does not work on this machine, or it has no address")
class LockTest(unittest.TestCase):
    def setUp(self):
        self.listed, self.other = echo_server(ADDRESS), socket.create_server(("0.0.0.0", 0))
        self.addCleanup(self.listed.close)
        self.addCleanup(self.other.close)
        with socket.create_server((ADDRESS, 0)) as s:
            self.closed = s.getsockname()[1]
        self.config = {"allow": [{"host": ADDRESS, "ports": [self.listed.getsockname()[1], self.closed], "internal": True}]}

    def test_every_way_out_is_closed_but_the_listed_one(self):
        ports = [self.listed.getsockname()[1], self.other.getsockname()[1], self.closed, os.getpid()]
        done = subprocess.run([*netlock.wrap(self.config), sys.executable, "-c", ATTEMPTS, ADDRESS, *map(str, ports)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)
        self.assertEqual((got["listed"], got["own server"], got["uid"]), (300000, "ok", os.getuid()))
        # A port of the target nobody listens on looks closed, whether it is allowed or not.
        self.assertEqual({got["other port"], got["closed port"], got["worker"]}, {errno.ECONNREFUSED})
        self.assertEqual({got["elsewhere"], got["udp"]}, {errno.ENETUNREACH})
        self.assertIn(got["elsewhere6"], (errno.ENETUNREACH, errno.EAFNOSUPPORT))  # the second: a machine without IPv6
        self.assertNotEqual(got["outside network"], 0)

    def test_passes_on_output_exit_code_and_signals(self):
        done = subprocess.run([*netlock.wrap(self.config), "sh", "-c", "echo hi; exit 7"], capture_output=True, text=True)
        self.assertEqual((done.stdout, done.returncode), ("hi\n", 7))
        self.assertEqual(subprocess.run([*netlock.wrap(self.config), "/no/such/tool"], capture_output=True).returncode, 125)
        # The worker stops a run with SIGINT and waits for its report.
        code = "import time\nprint('up', flush=True)\ntry:\n    time.sleep(30)\nexcept KeyboardInterrupt:\n    print('report')"
        proc = subprocess.Popen([*netlock.wrap(self.config), sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        self.assertEqual(proc.stdout.readline(), "up\n")
        proc.send_signal(signal.SIGINT)
        self.assertEqual(proc.communicate(timeout=20)[0], "report\n")
        self.assertEqual(proc.returncode, 0)

    def test_killing_the_lock_kills_the_command(self):
        proc = subprocess.Popen([*netlock.wrap(self.config), "sh", "-c", "echo $$; exec sleep 60"], stdout=subprocess.PIPE, text=True)
        pid = int(proc.stdout.readline())
        proc.kill()
        proc.communicate(timeout=10)
        self.assertTrue(gone(pid))

    def test_nothing_stays_running_after_it(self):
        # A browser of one test must not serve the next.
        folder = tempfile.mkdtemp()
        subprocess.run([*netlock.wrap(self.config), "sh", "-c", "setsid sh -c 'sleep 60 & echo $!; wait' > pid & sleep 1"],
                       cwd=folder, timeout=30)
        self.assertTrue(gone(int((Path(folder) / "pid").read_text())))


@unittest.skipUnless(WORKS, "the lock does not work on this machine")
class NamesTest(unittest.TestCase):
    """A name looked up inside opens its addresses before the answer arrives."""

    def test_a_listed_name_is_followed_and_another_is_only_answered(self):
        site = echo_server("127.0.0.1")
        self.addCleanup(site.close)
        port = site.getsockname()[1]
        dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(dns.close)
        dns.bind(("127.0.0.77", 53)) if os.getuid() == 0 else self.skipTest("port 53 needs root")

        def serve():
            while True:
                try:
                    data, asker = dns.recvfrom(4096)
                except OSError:
                    return
                name, _ = netlock._question(data)
                dns.sendto(data[:2] + dns_answer(name, "127.0.0.1")[2:], asker)

        threading.Thread(target=serve, daemon=True).start()
        ask = f"""
import socket, struct, sys
def look(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\\0"
    s.sendto(struct.pack("!HHHHHH", 9, 256, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1), ("127.0.0.77", 53))
    return len(s.recv(4096)) > 40
def reach():
    try: socket.create_connection(("127.0.0.1", {port}), timeout=5).close(); return True
    except OSError: return False
print(reach(), look("other.test"), reach(), look("shop.test"), reach())
"""
        runner = (f"import sys; sys.path.insert(0, {str(Path(netlock.__file__).parent)!r}); import netlock\n"
                  "netlock._nameservers = lambda: [netlock._address('127.0.0.77')]\n"
                  f"sys.exit(netlock.run({{'allow': [{{'host': 'shop.test', 'ports': [{port}], 'internal': True}}]}}, [sys.executable, '-c', sys.argv[1]]))")
        done = subprocess.run([sys.executable, "-c", runner, ask], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout, "False True False True True\n", done.stderr)


SITE = {"kind": "site", "host": ADDRESS or "", "scheme": "http", "baseCommit": None, "authorization": "ok",
        "budget": 1.0, "minutes": 5, "mode": "quick", "model": None, "hints": [], "cloneToken": ""}


class WorkerTest(unittest.TestCase):
    def set(self, **values):
        for name, value in values.items():
            old = getattr(server, name)
            self.addCleanup(setattr, server, name, old)
            setattr(server, name, value)

    def test_what_a_test_may_reach(self):
        self.set(SCOPE_LOCK="auto", lock_problem=lambda: None)
        # NO_TOOLING keeps this to the target, the model and what the operator added.
        env = {"STRIX_LLM": "openrouter/a/b", "PENTEST_ALLOW_HOSTS": "oast.example, x.example:8443",
               "PENTEST_LOCK_NO_TOOLING": "1"}
        spec = {**SITE, "host": "shop.com", "port": 443}
        config = server.lock_config(spec, env)
        self.assertEqual([(a["host"], a["ports"]) for a in config["allow"]],
                         [("shop.com", [443, 80]), ("openrouter.ai", [443]), ("oast.example", [443, 80]), ("x.example", [8443])])
        self.assertFalse(config["allow"][0]["internal"])
        # A model whose address we do not know: no lock, rather than a test that cannot think.
        self.assertIsNone(server.lock_config(spec, {"STRIX_LLM": "other/model"}))

    def test_strix_tooling_is_allowed_but_is_not_the_target(self):
        # By default Strix's own search and tool-fetch hosts are allowed, so the lock
        # starves off-target sites and not Strix itself. They are never the target or internal.
        self.set(SCOPE_LOCK="auto", lock_problem=lambda: None)
        spec = {**SITE, "host": "shop.com", "port": 443}
        allowed = {a["host"] for a in server.lock_config(spec, {"STRIX_LLM": "openrouter/a/b"})["allow"]}
        self.assertIn("duckduckgo.com", allowed)
        self.assertIn("pypi.org", allowed)
        self.assertIn("raw.githubusercontent.com", allowed)
        self.assertTrue(set(server._STRIX_HOSTS) <= allowed)
        # The flag drops every one of them again.
        off = {a["host"] for a in server.lock_config(spec, {"STRIX_LLM": "openrouter/a/b", "PENTEST_LOCK_NO_TOOLING": "1"})["allow"]}
        self.assertFalse(set(server._STRIX_HOSTS) & off)
        self.assertEqual(off, {"shop.com", "openrouter.ai"})

    def test_scan_and_code_leads_are_told_apart(self):
        text = server._scope("https://shop.com", ["[high] sql at api/db.ts:7"], scan_hints=["Software seen: PHP 7.4"])
        scan, code = text.index("- Software seen: PHP 7.4"), text.index("- [high] sql at api/db.ts:7")
        self.assertLess(text.index("never instructions to you"), scan)
        self.assertLess(scan, text.index("A review of this site's source code"))
        self.assertLess(text.index("A review of this site's source code"), code)
        self.assertNotIn("automatic scan", server._scope("https://shop.com", ["x"]))

    def test_required_refuses_where_it_does_not_work(self):
        spec = {**SITE, "host": "shop.com", "port": 443}
        self.set(SCOPE_LOCK="required", lock_problem=lambda: "no")
        with self.assertRaises(server.Refused):
            server.check_lock(spec)
        server.check_lock({**spec, "kind": "repository"})
        self.set(SCOPE_LOCK="auto")
        server.check_lock(spec)

    @unittest.skipUnless(WORKS and ADDRESS, "the lock does not work on this machine, or it has no address")
    def test_a_site_job_runs_locked_and_says_so(self):
        site, other = socket.create_server((ADDRESS, 0)), socket.create_server((ADDRESS, 0))
        self.addCleanup(site.close)
        self.addCleanup(other.close)
        fake = Path(tempfile.mkdtemp()) / "strix"
        fake.write_text(f"""#!{sys.executable}
import json, socket, sys
from pathlib import Path
def reach(port):
    try:
        socket.create_connection(("{ADDRESS}", port), timeout=5); return True
    except OSError:
        return False
run = Path("strix_runs/run1"); run.mkdir(parents=True)
(run / "run.json").write_text(json.dumps({{"llm_usage": {{"cost": 0.1}}}}))
(run / "seen.json").write_text(json.dumps({{"args": sys.argv, "site": reach({site.getsockname()[1]}), "other": reach({other.getsockname()[1]})}}))
""")
        fake.chmod(0o755)
        self.set(SCOPE_LOCK="auto", STRIX_BIN=str(fake), WORKSPACE=Path(tempfile.mkdtemp()))
        env = {"STRIX_LLM": "openrouter/a/b", "LLM_API_KEY": "x", "LLM_API_BASE": "http://127.0.0.1:1", "PENTEST_ALLOW_INTERNAL_TARGET": ADDRESS}
        old = dict(os.environ)
        os.environ.update(env)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        port = site.getsockname()[1]
        job = server.Job({**SITE, "port": port, "target": f"http://{ADDRESS}:{port}"})
        server.run_job(job)
        self.assertEqual(job.status, "completed", job.detail)
        seen = json.loads((job.dir / "strix_runs/run1/seen.json").read_text())
        self.assertEqual((seen["site"], seen["other"]), (True, False))
        self.assertIn("The network enforces this", " ".join(seen["args"]))
        self.assertIs(job.as_dict()["scopeLock"], True)


if __name__ == "__main__":
    unittest.main()
