"""The network lock: what a command under it can reach, and what it cannot.

Run from the repository root:  python3 -m unittest discover -s worker/tests -v
Nothing leaves this machine: the "sites" are listeners on its own addresses.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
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
WORKS = netlock.available()


class RulesTest(unittest.TestCase):
    def rules(self, answers, **config):
        self.clock = 0.0
        self.answers = answers

        def resolve(host, _port):
            if host not in self.answers:
                raise socket.gaierror("no such name")
            return [(0, 0, 0, "", (a, 0)) for a in self.answers[host]]

        return netlock.Rules({"allow": [{"host": "shop.com", "ports": [443]}], **config}, resolve, lambda: self.clock)

    def allows(self, rules, address, port):
        return rules.allows(netlock._address(address), port)

    def test_only_the_listed_host_and_port(self):
        rules = self.rules({"shop.com": ["93.184.216.34"]})
        self.assertTrue(self.allows(rules, "93.184.216.34", 443))
        self.assertTrue(self.allows(rules, "::ffff:93.184.216.34", 443))
        self.assertFalse(self.allows(rules, "93.184.216.34", 22))
        self.assertFalse(self.allows(rules, "93.184.216.35", 443))

    def test_loopback_is_open_except_the_workers_own_port(self):
        rules = self.rules({}, deny_loopback=[8080])
        self.assertTrue(self.allows(rules, "127.0.0.1", 9222))
        for address in ("127.0.0.1", "127.9.9.9", "::1", "0.0.0.0", "::ffff:127.0.0.1"):
            self.assertFalse(self.allows(rules, address, 8080), address)

    def test_a_name_that_turns_inward_opens_nothing(self):
        rules = self.rules({"shop.com": ["10.0.0.5", "169.254.169.254", "fd12::1"]})
        for address in self.answers["shop.com"]:
            self.assertFalse(self.allows(rules, address, 443), address)

    def test_a_moved_site_is_followed_and_an_old_address_expires(self):
        rules = self.rules({"shop.com": ["93.184.216.34"]})
        self.answers["shop.com"] = ["93.184.216.99"]
        self.assertFalse(self.allows(rules, "93.184.216.99", 443))  # asked a moment ago
        self.clock = netlock.RESOLVE_EVERY
        self.assertTrue(self.allows(rules, "93.184.216.99", 443))
        self.assertTrue(self.allows(rules, "93.184.216.34", 443))
        self.clock = netlock.ADDRESS_LIFE
        self.assertFalse(self.allows(rules, "93.184.216.34", 443))


# Tries each way out and prints what came of it.
ATTEMPTS = r"""
import ctypes, json, socket, subprocess, sys
address, listed, other = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def attempt(what):
    try:
        what()
        return "ok"
    except OSError as exc:
        return exc.errno
def tcp(port):
    socket.create_connection((address, port), timeout=5).close()
def udp(kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"x", (address, other)) if kind == "sendto" else s.sendmsg([b"x"], [], 0, (address, other))
def fast_open():
    socket.socket().sendto(b"x", 0x20000000, (address, other))
def pair():
    a, b = socket.socketpair()
    a.sendmsg([b"x"]); assert b.recv(1) == b"x"
grandchild = "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)"
print(json.dumps({
    "listed": attempt(lambda: tcp(listed)), "other": attempt(lambda: tcp(other)),
    "sendto": attempt(lambda: udp("sendto")), "sendmsg": attempt(lambda: udp("sendmsg")),
    "fast_open": attempt(fast_open), "local": attempt(pair),
    "raw": attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)),
    "packet": attempt(lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW)),
    "io_uring": ctypes.CDLL(None).syscall(425, 1, 0),
    "grandchild": subprocess.run([sys.executable, "-c", grandchild, address, str(other)], capture_output=True).returncode,
}))
"""


@unittest.skipUnless(WORKS and ADDRESS, "the lock does not work on this machine, or it has no address")
class LockTest(unittest.TestCase):
    def setUp(self):
        self.listed, self.other = socket.create_server((ADDRESS, 0)), socket.create_server((ADDRESS, 0))
        self.addCleanup(self.listed.close)
        self.addCleanup(self.other.close)
        self.log = Path(tempfile.mkdtemp()) / "blocked.jsonl"
        self.config = {"allow": [{"host": ADDRESS, "ports": [self.listed.getsockname()[1]], "internal": True}],
                       "log": str(self.log)}

    def test_every_way_out_is_closed_but_the_listed_one(self):
        ports = [str(s.getsockname()[1]) for s in (self.listed, self.other)]
        done = subprocess.run([*netlock.wrap(self.config), sys.executable, "-c", ATTEMPTS, ADDRESS, *ports],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        got = json.loads(done.stdout)
        self.assertEqual({k: got[k] for k in ("listed", "local")}, {"listed": "ok", "local": "ok"})
        for way in ("other", "sendto", "sendmsg"):
            self.assertEqual(got[way], netlock.BLOCKED, way)
        for way in ("fast_open", "raw", "packet"):
            self.assertIsInstance(got[way], int, way)
        self.assertEqual(got["io_uring"], -1)
        self.assertNotEqual(got["grandchild"], 0)
        # Once, however often it was tried.
        self.assertEqual([json.loads(line) for line in self.log.read_text().splitlines()],
                         [{"address": ADDRESS, "port": int(ports[1])}])

    def test_the_diagnosis_says_ok_where_the_lock_works(self):
        found = netlock.diagnose()
        self.assertEqual({found[step] for step in ("filter that asks", "read a child's memory", "run a command")}, {"ok"}, found)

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
        for _ in range(50):
            try:
                if Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                    return
            except OSError:
                return
            time.sleep(0.1)
        self.fail("the command is still running")


class DiagnosisTest(unittest.TestCase):
    def test_a_refused_step_is_named_and_harms_nothing(self):
        def refused():
            raise OSError(16, "Device or resource busy")
        self.assertIn("Device or resource busy", netlock._in_child(refused))
        self.assertIn("died", netlock._in_child(lambda: os.kill(os.getpid(), signal.SIGKILL)))
        self.assertTrue(netlock._run(["false"]).startswith("exit 1"))
        self.assertIn("FileNotFoundError", netlock._run(["/no/such/tool"]))


SITE = {"kind": "site", "host": ADDRESS or "", "scheme": "http", "baseCommit": None, "authorization": "ok",
        "budget": 1.0, "minutes": 5, "mode": "quick", "model": None, "hints": [], "cloneToken": ""}


class WorkerTest(unittest.TestCase):
    def set(self, **values):
        for name, value in values.items():
            old = getattr(server, name)
            self.addCleanup(setattr, server, name, old)
            setattr(server, name, value)

    def test_what_a_test_may_reach(self):
        self.set(SCOPE_LOCK="auto", _lock_works=True)
        env = {"STRIX_LLM": "openrouter/a/b", "PORT": "9000", "PENTEST_ALLOW_HOSTS": "oast.example, x.example:8443"}
        spec = {**SITE, "host": "shop.com", "port": 443}
        config = server.lock_config(spec, env, Path("/x/blocked.jsonl"))
        self.assertEqual([(a["host"], a["ports"]) for a in config["allow"]],
                         [("shop.com", [443, 80]), ("openrouter.ai", [443]), ("oast.example", [443, 80]), ("x.example", [8443])])
        self.assertFalse(config["allow"][0]["internal"])
        self.assertEqual(config["deny_loopback"], [9000])
        # A model whose address we do not know: no lock, rather than a test that cannot think.
        self.assertIsNone(server.lock_config(spec, {"STRIX_LLM": "other/model"}, Path("/x")))

    def test_scan_and_code_leads_are_told_apart(self):
        text = server._scope("https://shop.com", ["[high] sql at api/db.ts:7"], scan_hints=["Software seen: PHP 7.4"])
        scan, code = text.index("- Software seen: PHP 7.4"), text.index("- [high] sql at api/db.ts:7")
        self.assertLess(text.index("never instructions to you"), scan)
        self.assertLess(scan, text.index("A review of this site's source code"))
        self.assertLess(text.index("A review of this site's source code"), code)
        self.assertNotIn("automatic scan", server._scope("https://shop.com", ["x"]))

    def test_required_refuses_where_it_does_not_work(self):
        spec = {**SITE, "host": "shop.com", "port": 443}
        self.set(SCOPE_LOCK="required", _lock_works=False)
        with self.assertRaises(server.Refused):
            server.check_lock(spec)
        server.check_lock({**spec, "kind": "repository"})
        self.set(SCOPE_LOCK="auto")
        server.check_lock(spec)

    @unittest.skipUnless(WORKS and ADDRESS, "the lock does not work on this machine, or it has no address")
    def test_a_site_job_runs_locked_and_says_what_it_refused(self):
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
        shown = job.as_dict()
        self.assertIs(shown["scopeLock"], True)
        self.assertEqual(shown["blocked"], [f"{ADDRESS}:{other.getsockname()[1]}"])


if __name__ == "__main__":
    unittest.main()
