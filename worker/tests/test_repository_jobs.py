"""Source-code jobs of the worker: what is refused, what runs, what is left behind.

Run from the repository root:  python3 -m unittest discover -s worker/tests -v
The clone tests reach github.com (a tiny public repository); Strix itself is
replaced by a script, so no model is called.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TMP = tempfile.mkdtemp(prefix="worker-test-")
FAKE = Path(TMP) / "fake-strix"
# Stands in for Strix: records its arguments and what it could see, then writes
# one finding the way Strix does.
FAKE.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
target = args[args.index("-t") + 1]
run = Path("strix_runs/run1"); run.mkdir(parents=True)
(run / "run.json").write_text(json.dumps({"llm_usage": {"cost": 0.12}}))
(run / "seen.json").write_text(json.dumps({
    "args": args, "files": sorted(os.listdir(target)) if os.path.isdir(target) else None,
    "env": {k: v for k, v in os.environ.items() if k.startswith("GIT_CONFIG")},
}))
(run / "vulnerabilities.json").write_text(json.dumps([{
    "id": "v1", "severity": "HIGH", "title": "SQL injection", "description": "d", "cwe": "89",
    "code_locations": [{"file": "app/db.py", "start_line": 7, "end_line": 9,
                        "snippet": "q", "fix_before": "a", "fix_after": "b"}],
}]))
""")
FAKE.chmod(FAKE.stat().st_mode | stat.S_IXUSR)

os.environ.update(PENTEST_WORKSPACE=str(Path(TMP) / "jobs"), PENTEST_STRIX_BIN=str(FAKE),
                  STRIX_LLM="test/model", LLM_API_KEY="not-a-real-key")
import server  # noqa: E402

REPO = "https://github.com/octocat/Hello-World"
SECRET = "ghs_THISISAFAKETOKEN1234567890"


def body(**over):
    base = {"kind": "repository", "target": REPO, "authorization": "We may review octocat/Hello-World.",
            "budgetUsd": 1, "minutes": 5}
    base.update(over)
    return base


def everything_under(path: Path) -> str:
    out = []
    for f in path.rglob("*"):
        if f.is_file():
            out.append(f.read_text(errors="replace"))
    return "\n".join(out)


class Refusals(unittest.TestCase):
    def refused(self, text, **over):
        with self.assertRaises(server.Refused) as ctx:
            server.validate(body(**over))
        self.assertIn(text, str(ctx.exception))

    def test_accepts_a_named_repository(self):
        spec = server.validate(body())
        self.assertEqual(spec["kind"], "repository")
        self.assertEqual(spec["target"], REPO)
        self.assertEqual(server.validate(body(target=REPO + ".git"))["target"], REPO)

    def test_authorisation_must_name_owner_and_repo(self):
        self.refused("does not name", authorization="We may review Hello-World.")
        self.refused("does not name", authorization="We may review octocat/Hello-World-2.")
        self.refused("does not name", authorization="We may review evil/octocat/Hello-World.x")
        self.refused("authorization is required", authorization="  ")

    def test_only_github_repository_addresses(self):
        for bad in ("https://gitlab.com/a/b", "http://github.com/a/b", "https://github.com/a",
                    "https://github.com/a/b/tree/main", "https://github.com/a/b;rm -rf /",
                    "https://github.com/a/..", "/etc", "file:///etc", "https://github.com.evil.net/a/b"):
            self.refused("must look like", target=bad, authorization="We may review a/b.")

    def test_token_must_look_like_a_token(self):
        self.refused("cloneToken", cloneToken="abc def")
        self.refused("cloneToken", cloneToken="x\nAUTHORIZATION: evil")
        self.refused("cloneToken", cloneToken=["x"])

    def test_unknown_kind(self):
        self.refused("kind must be", kind="folder")

    def test_a_site_job_takes_code_leads_into_its_instruction(self):
        text = server._scope("https://shop.example", ["sql injection in app/db.py:7", "reflected xss in routes/search.js:12"])
        self.assertIn("Test only https://shop.example", text)
        self.assertIn("- sql injection in app/db.py:7", text)
        self.assertIn("not confirmed", text)
        self.assertNotIn("leads", server._scope("https://shop.example"))
        # A site scope asks the agent to take screenshots as evidence of the work.
        self.assertIn("agent-browser screenshot", text)
        self.refused("hints are for a site", hints=["x"])
        self.refused("scanHints are for a site", scanHints=["x"])
        self.refused("hints must be a list", hints="x")
        self.refused("scanHints must be a list", scanHints=[1])
        self.refused("hints must be a list", hints=["x"] * (server.MAX_HINTS + 1))

    def test_a_job_returns_the_screenshots_it_took(self):
        import server, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            job = type("J", (), {})()
            job.dir = Path(tmp)
            self.assertEqual(server._collect_shots(job), [])  # no shots dir yet
            shots = Path(tmp) / "shots"; shots.mkdir()
            (shots / "01-home.png").write_bytes(b"\x89PNG\r\n" + b"a" * 20)
            (shots / "02-login.png").write_bytes(b"\x89PNG\r\n" + b"b" * 20)
            (shots / "huge.png").write_bytes(b"\x89PNG" + b"c" * (server.SHOT_MAX_BYTES + 1))
            (shots / "notes.txt").write_text("ignored")
            out = server._collect_shots(job)
            self.assertEqual([s["name"] for s in out], ["01-home", "02-login"])  # png only, oversize dropped
            self.assertTrue(all(s["type"] == "image/png" and s["image"] for s in out))

    def test_a_jobs_log_is_readable_with_keys_hidden(self):
        import server, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            job = type("J", (), {})()
            job.dir = Path(tmp)
            (Path(tmp) / "strix.log").write_text("\x1b[31mstarting\x1b[0m\nusing key sk-or-v1-abcdefghijkl\nError: boom\n")
            text = server._log_tail(job)
            self.assertIn("starting", text)
            self.assertIn("Error: boom", text)
            self.assertNotIn("sk-or-v1-abcdefghijkl", text)
            self.assertNotIn("\x1b", text)

    def test_site_jobs_keep_their_gates(self):
        with self.assertRaises(server.Refused) as ctx:
            server.validate({"target": "https://localhost", "authorization": "We may test localhost.",
                             "budgetUsd": 1, "minutes": 5})
        self.assertNotIn("must look like", str(ctx.exception))


class Runs(unittest.TestCase):
    def run_job(self, **over):
        job = server.Job(server.validate(body(**over)))
        server.run_job(job)
        return job

    def test_reviews_the_clone_and_deletes_it(self):
        # No token: the practice repository is public, and GitHub rejects a
        # made-up token even there (the next test relies on that).
        job = self.run_job()
        self.assertEqual(job.status, "completed", job.detail)
        seen = json.loads((job.dir / "strix_runs/run1/seen.json").read_text())
        self.assertIn("README", seen["files"])
        self.assertNotIn(".git", seen["files"])
        self.assertEqual(seen["args"][seen["args"].index("-t") + 1], str(job.dir / "source"))
        # Strix never receives git's credentials.
        self.assertEqual(seen["env"], {})
        finding = job.findings[0]
        self.assertEqual(finding["asset"], REPO + ":app/db.py:7")
        self.assertEqual(finding["asset_type"], "code")
        self.assertEqual(finding["code_locations"][0]["fix_after"], "b")
        self.assertEqual(job.cost, 0.12)
        # The customer's code is gone.
        self.assertFalse((job.dir / "source").exists())
        self.assertNotIn("cloneToken", job.spec)

    def test_a_repository_that_cannot_be_cloned_fails_cleanly(self):
        job = self.run_job(target="https://github.com/octocat/no-such-repository-8200",
                           authorization="We may review octocat/no-such-repository-8200.",
                           cloneToken=SECRET)
        self.assertEqual(job.status, "failed")
        self.assertIn("could not clone", job.detail)
        self.assertEqual(job.findings, [])
        self.assertFalse((job.dir / "source").exists())
        # The token was sent to GitHub (which rejected it) and is kept nowhere.
        self.assertNotIn(SECRET, json.dumps(job.as_dict()) + json.dumps(job.spec) + everything_under(job.dir))

    def test_a_crashing_review_still_deletes_the_code(self):
        old = server.STRIX_BIN
        server.STRIX_BIN = "/nonexistent/strix"
        try:
            job = self.run_job()
        finally:
            server.STRIX_BIN = old
        self.assertEqual(job.status, "failed")
        self.assertFalse((job.dir / "source").exists())


class Credit(unittest.TestCase):
    """A job the model account cannot pay for is refused before it starts."""

    def setUp(self):
        self._env = {k: os.environ.get(k) for k in ("LLM_API_KEY", "STRIX_LLM")}
        os.environ.update(LLM_API_KEY="k", STRIX_LLM="openrouter/z-ai/glm-5.3")

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    @staticmethod
    def _answers(credits=None, key=None):
        def get(url, _key):
            body = credits if url.endswith("/credits") else key
            if isinstance(body, Exception):
                raise body
            return {"data": body or {}}
        return get

    def test_the_smaller_of_balance_and_key_limit_is_what_is_left(self):
        import server
        get = self._answers({"total_credits": 10, "total_usage": 7.2}, {"limit_remaining": 92.7})
        self.assertAlmostEqual(server.credit_left(get), 2.8)
        get = self._answers({"total_credits": 500, "total_usage": 7.2}, {"limit_remaining": 40})
        self.assertAlmostEqual(server.credit_left(get), 40)

    def test_a_key_without_a_limit_leaves_the_balance(self):
        import server
        get = self._answers({"total_credits": 10, "total_usage": 4}, {"limit_remaining": None})
        self.assertAlmostEqual(server.credit_left(get), 6)

    def test_not_knowable_is_none_and_refuses_nothing(self):
        import server
        self.assertIsNone(server.credit_left(self._answers(OSError("down"), OSError("down"))))
        os.environ["STRIX_LLM"] = "anthropic/claude"
        self.assertIsNone(server.credit_left(self._answers({"total_credits": 1, "total_usage": 1}, {})))
        server.check_credit({"budget": 5.0}, None)

    def test_a_job_needs_its_cap_and_the_reserve_and_is_refused_with_the_numbers(self):
        import server
        with self.assertRaises(server.Refused) as caught:
            server.check_credit({"budget": 5.0}, 7.5, reserve=5)
        self.assertIn("$7.50", str(caught.exception))
        self.assertIn("needs $10", str(caught.exception))
        # The cap alone is not enough: both runs that died had more than nothing left.
        with self.assertRaises(server.Refused):
            server.check_credit({"budget": 2.0}, 2.79, reserve=5)
        server.check_credit({"budget": 5.0}, 10.0, reserve=5)
        server.check_credit({"budget": 2.0}, 2.79, reserve=0)

    def test_a_traceback_is_reported_by_its_error_line(self):
        import server
        log = Path(TMP) / "trace.log"
        log.write_text("Traceback (most recent call last):\n  File \"x.py\", line 1, in f\n    raise APIError(\n"
                       "litellm.exceptions.APIError: OpenrouterException - would exceed your available credits\n")
        said = server._last_words(log)
        self.assertTrue(said.startswith("litellm.exceptions.APIError: OpenrouterException"), said)


class Model(unittest.TestCase):
    """A job may choose its OpenRouter model; the privacy rule stays the worker's."""

    ENV = {"STRIX_LLM": "openrouter/z-ai/glm-5.3",
           "LLM_EXTRA_BODY": json.dumps({"provider": {"only": ["fireworks"], "zdr": True, "data_collection": "deny"}})}

    def setUp(self):
        self._env = {k: os.environ.get(k) for k in self.ENV}
        os.environ.update(self.ENV)

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _body(self, **more):
        return {"kind": "repository", "target": "https://github.com/octocat/Hello-World",
                "authorization": "Review of octocat/Hello-World, authorised by its owner.",
                "budgetUsd": 1, "minutes": 5, **more}

    def test_no_model_means_the_workers_own(self):
        import server
        spec = server.validate(self._body())
        self.assertIsNone(spec["model"])
        changed = server.model_env(spec, dict(os.environ))
        self.assertNotIn("STRIX_LLM", changed)
        # The worker's own model keeps its provider pin.
        self.assertEqual(json.loads(changed["LLM_EXTRA_BODY"])["provider"],
                         {"only": ["fireworks"], "zdr": True, "data_collection": "deny"})
        self.assertEqual(server.model_of(spec), "z-ai/glm-5.3")

    def test_every_call_gets_an_output_limit_unless_the_worker_set_its_own(self):
        import server
        spec = server.validate(self._body())
        self.assertEqual(json.loads(server.model_env(spec, dict(os.environ))["LLM_EXTRA_BODY"])["max_tokens"],
                         server.MAX_OUTPUT_TOKENS)
        self.assertEqual(json.loads(server.model_env(spec, {"STRIX_LLM": "openrouter/z-ai/glm-5.3"})["LLM_EXTRA_BODY"]),
                         {"max_tokens": server.MAX_OUTPUT_TOKENS})
        own = {"STRIX_LLM": "openrouter/z-ai/glm-5.3", "LLM_EXTRA_BODY": json.dumps({"max_tokens": 8000})}
        self.assertEqual(json.loads(server.model_env(spec, own)["LLM_EXTRA_BODY"])["max_tokens"], 8000)
        broken = {"STRIX_LLM": "openrouter/z-ai/glm-5.3", "LLM_EXTRA_BODY": "not json"}
        self.assertEqual(json.loads(server.model_env(spec, broken)["LLM_EXTRA_BODY"]), {"max_tokens": server.MAX_OUTPUT_TOKENS})

    def test_the_workers_own_model_by_name_changes_nothing(self):
        import server
        spec = server.validate(self._body(model="z-ai/glm-5.3"))
        changed = server.model_env(spec, dict(os.environ))
        self.assertNotIn("STRIX_LLM", changed)
        self.assertEqual(json.loads(changed["LLM_EXTRA_BODY"])["provider"]["only"], ["fireworks"])

    def test_another_model_drops_the_provider_pin_and_keeps_zero_retention(self):
        import server
        spec = server.validate(self._body(model="deepseek/deepseek-v4:nitro"))
        changed = server.model_env(spec, dict(os.environ))
        self.assertEqual(changed["STRIX_LLM"], "openrouter/deepseek/deepseek-v4:nitro")
        self.assertEqual(json.loads(changed["LLM_EXTRA_BODY"]),
                         {"provider": {"zdr": True, "data_collection": "deny"}, "max_tokens": server.MAX_OUTPUT_TOKENS})
        self.assertEqual(server.model_of(spec), "deepseek/deepseek-v4:nitro")

    def test_what_is_not_a_model_id_is_refused(self):
        import server
        for bad in ("glm", "z-ai/glm 5", "../../etc", "a/b;rm -rf", "openrouter/z-ai/glm-5.3", 7, "", "A/B"):
            with self.assertRaises(server.Refused, msg=repr(bad)):
                server.validate(self._body(model=bad))

    def test_a_worker_on_another_provider_lets_no_job_choose(self):
        import server
        os.environ["STRIX_LLM"] = "anthropic/claude"
        with self.assertRaises(server.Refused):
            server.validate(self._body(model="z-ai/glm-5.3"))


HEAD = "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d"    # octocat/Hello-World, master
PARENT = "553c2077f0edc3d5dc5d17262f6aa498e69d6f8e"  # the commit before it: README differs


class Changes(unittest.TestCase):
    """A review that names the commit of the last one reads only what changed since."""

    def run_job(self, **over):
        job = server.Job(server.validate(body(**over)))
        server.run_job(job)
        return job

    def test_a_review_says_which_commit_it_read(self):
        job = self.run_job()
        self.assertEqual(job.commit, HEAD)
        self.assertEqual(job.scope, "full")
        self.assertEqual(job.as_dict()["commit"], HEAD)

    def test_no_new_commit_means_no_run_and_no_cost(self):
        job = self.run_job(baseCommit=HEAD)
        self.assertEqual(job.status, "completed", job.detail)
        self.assertEqual(job.scope, "unchanged")
        self.assertIn("no new commits", job.detail)
        self.assertEqual(job.cost, 0.0)
        self.assertEqual(job.findings, [])
        # Strix never started, and the clone is gone all the same.
        self.assertFalse((job.dir / "strix_runs").exists())
        self.assertFalse((job.dir / "source").exists())

    def test_new_commits_narrow_the_review_to_the_changed_files(self):
        job = self.run_job(baseCommit=PARENT)
        self.assertEqual(job.status, "completed", job.detail)
        self.assertEqual(job.scope, "changes")
        self.assertEqual(job.changed, ["README"])
        seen = json.loads((job.dir / "strix_runs/run1/seen.json").read_text())
        instruction = seen["args"][seen["args"].index("--instruction") + 1]
        self.assertIn("Review only what changed", instruction)
        self.assertIn("- README", instruction)
        self.assertIn(PARENT[:12], instruction)
        self.assertNotIn(".git", seen["files"])
        self.assertEqual(job.as_dict()["changedFiles"], 1)

    def test_a_commit_that_is_gone_means_a_full_review(self):
        job = self.run_job(baseCommit="0123456789abcdef0123456789abcdef01234567")
        self.assertEqual(job.status, "completed", job.detail)
        self.assertEqual(job.scope, "full")
        seen = json.loads((job.dir / "strix_runs/run1/seen.json").read_text())
        self.assertNotIn("Review only what changed", seen["args"][seen["args"].index("--instruction") + 1])

    def test_what_is_not_a_commit_id_is_refused(self):
        for bad in ("HEAD", "7fd1a60", HEAD.upper(), HEAD + "0", 7, "main; rm -rf /"):
            with self.assertRaises(server.Refused, msg=repr(bad)):
                server.validate(body(baseCommit=bad))

    def test_text_pictures_and_lock_files_are_not_code(self):
        self.assertEqual(
            server.reviewable(["README.md", "docs/guide.MDX", "public/logo.png", "pnpm-lock.yaml", "apps/web/package-lock.json",
                               "LICENSE", "src/app.ts", "Dockerfile", "apps/web/package.json", ".github/workflows/ci.yml", ""]),
            ["src/app.ts", "Dockerfile", "apps/web/package.json", ".github/workflows/ci.yml"])


class Tools(unittest.TestCase):
    """A scan with tools only: what each tool's output becomes, and what a run does."""

    SRC = Path("/workspace/source")
    TARGET = "https://github.com/acme/shop"

    def test_opengrep_is_one_finding_per_rule_with_its_places(self):
        import code_tools
        data = {"results": [
            {"check_id": "opt.opengrep-rules.python.8200.python.sql-string-format", "path": "/workspace/source/app/db.py", "start": {"line": 7},
             "extra": {"severity": "ERROR", "message": "SQL built by   string formatting.", "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
            {"check_id": "opt.opengrep-rules.python.8200.python.sql-string-format", "path": "/workspace/source/app/orders.py", "start": {"line": 30},
             "extra": {"severity": "ERROR", "message": "SQL built by string formatting.", "metadata": {}}},
            {"check_id": "opt.opengrep-rules.yaml.8200.yaml.actions-pull-request-target", "path": "/workspace/source/.github/workflows/ci.yml", "start": {"line": 3},
             "extra": {"severity": "WARNING", "message": "Runs on pull_request_target.", "metadata": {}}},
        ]}
        found = code_tools.read_opengrep(data, self.SRC, self.TARGET)
        self.assertEqual(len(found), 2)
        sql = found[0]
        self.assertEqual(sql["severity"], "high")
        self.assertEqual(sql["title"], "sql string format (2 places)")
        self.assertEqual(sql["asset"], self.TARGET + ":app/db.py:7")
        self.assertEqual(sql["cwe"], "CWE-89")
        self.assertIn("- app/orders.py:30", sql["description"])
        self.assertEqual(sql["source"], "opengrep")
        self.assertEqual(found[1]["severity"], "medium")
        # What a rule means depends on the code: the platform writes its Hebrew, not a fixed sentence here.
        self.assertNotIn("he", sql)
        self.assertEqual(code_tools.read_opengrep({}, self.SRC, self.TARGET), [])

    def test_each_place_carries_its_line_of_code(self):
        import code_tools
        data = {"results": [
            {"check_id": "x.sql-string-format", "path": "/workspace/source/app/db.py", "start": {"line": 7},
             "extra": {"severity": "ERROR", "message": "SQL.", "lines": "    cur.execute(f\"SELECT * FROM users WHERE id={uid}\")"}},
            {"check_id": "x.hardcoded-secret-assignment", "path": "/workspace/source/app/cfg.py", "start": {"line": 2},
             "extra": {"severity": "WARNING", "message": "Secret.", "lines": "API_TOKEN = \"sk_live_abcdef123456\""}},
        ]}
        found = {f["source"] + f["title"]: f for f in code_tools.read_opengrep(data, self.SRC, self.TARGET)}
        sql = next(f for f in found.values() if "sql" in f["title"])
        self.assertEqual(sql["code_locations"][0]["file"], "app/db.py")
        self.assertEqual(sql["code_locations"][0]["start_line"], 7)
        self.assertIn("SELECT * FROM users", sql["code_locations"][0]["snippet"])
        secret = next(f for f in found.values() if "secret" in f["title"])
        # A rule about secrets shows its line with the value hidden.
        self.assertNotIn("sk_live_abcdef123456", json.dumps(secret))
        self.assertIn("API_TOKEN", secret["code_locations"][0]["snippet"])

    def test_osv_is_one_finding_per_library_and_advisory_with_the_fixed_version(self):
        import code_tools
        data = {"results": [{"source": {"path": "/workspace/source/pnpm-lock.yaml", "type": "lockfile"}, "packages": [{
            "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
            "vulnerabilities": [
                {"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command injection in lodash",
                 "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                 "database_specific": {"severity": "HIGH"}},
                {"id": "GHSA-29mw-wpgm-hmr9", "aliases": ["CVE-2020-28500"], "summary": "ReDoS in lodash", "database_specific": {"severity": "MODERATE"}},
            ],
            "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"},
                       {"ids": ["GHSA-29mw-wpgm-hmr9"], "aliases": ["CVE-2020-28500"], "max_severity": ""}],
        }]}]}
        found = code_tools.read_osv(data, self.SRC, self.TARGET)
        self.assertEqual([f["title"] for f in found], ["CVE-2021-23337 in lodash 4.17.20", "CVE-2020-28500 in lodash 4.17.20"])
        self.assertEqual([f["severity"] for f in found], ["high", "medium"])
        self.assertEqual(found[0]["remediation"], "Upgrade lodash to 4.17.21 or later.")
        self.assertEqual(found[0]["asset"], self.TARGET + ":pnpm-lock.yaml")
        self.assertIn("לעדכן את lodash לגרסה 4.17.21", found[0]["he"]["todo"])
        # No groups in the output: every advisory stands for itself.
        del data["results"][0]["packages"][0]["groups"]
        self.assertEqual(len(code_tools.read_osv(data, self.SRC, self.TARGET)), 2)
        self.assertEqual(code_tools.read_osv({"results": []}, self.SRC, self.TARGET), [])

    def test_a_library_installed_only_for_development_is_low(self):
        import code_tools, tempfile
        lock = {
            "lockfileVersion": "9.0",
            "importers": {".": {
                "dependencies": {"express": {"specifier": "^4", "version": "4.19.2"}},
                "devDependencies": {"vitest": {"specifier": "^3", "version": "3.2.4(@types/node@22.0.0)"},
                                    "shared": {"specifier": "^1", "version": "1.0.0"}},
            }},
            "snapshots": {
                "express@4.19.2": {"dependencies": {"shared": "1.0.0", "qs": "6.11.0"}},
                "qs@6.11.0": {},
                "shared@1.0.0": {},
                "vitest@3.2.4(@types/node@22.0.0)": {"dependencies": {"tinypool": "1.1.1", "alias": "real-lib@2.0.0"}},
                "tinypool@1.1.1": {},
                "real-lib@2.0.0": {},
            },
        }
        self.assertEqual(code_tools._pnpm_dev_only(lock), {("vitest", "3.2.4"), ("tinypool", "1.1.1"), ("real-lib", "2.0.0")})
        self.assertEqual(code_tools._pnpm_dev_only({"packages": {"/jest@29.0.0": {"dev": True}, "/@scope/x@1.0.0(p@1)": {"dev": True},
                                                                 "/react@18.0.0": {"dev": False}}}),
                         {("jest", "29.0.0"), ("@scope/x", "1.0.0")})
        self.assertEqual(code_tools._npm_dev_only({"packages": {"": {}, "node_modules/jest": {"version": "29.0.0", "dev": True},
                                                                "node_modules/react": {"version": "18.0.0"}}}), {("jest", "29.0.0")})
        with tempfile.TemporaryDirectory() as tmp:
            import yaml
            src = Path(tmp)
            (src / "pnpm-lock.yaml").write_text(yaml.safe_dump(lock))
            vuln = lambda vid: {"id": vid, "summary": "bad", "database_specific": {"severity": "CRITICAL"}}
            data = {"results": [{"source": {"path": str(src / "pnpm-lock.yaml")}, "packages": [
                {"package": {"name": "tinypool", "version": "1.1.1", "ecosystem": "npm"}, "vulnerabilities": [vuln("GHSA-1")]},
                {"package": {"name": "qs", "version": "6.11.0", "ecosystem": "npm"}, "vulnerabilities": [vuln("GHSA-2")]},
            ]}]}
            dev, live = code_tools.read_osv(data, src, self.TARGET)
            self.assertEqual((dev["severity"], live["severity"]), ("low", "critical"))
            self.assertIn("dev-only", dev["tags"])
            self.assertIn("devDependencies", dev["he"]["what"])
            self.assertNotIn("dev-only", live["tags"])
        # osv-scanner's own group, when it gives one, is enough.
        data = {"results": [{"source": {"path": "/nowhere/package-lock.json"}, "packages": [
            {"package": {"name": "jest", "version": "29.0.0"}, "dependency_groups": ["dev"],
             "vulnerabilities": [{"id": "GHSA-3", "database_specific": {"severity": "HIGH"}}]}]}]}
        self.assertEqual(code_tools.read_osv(data, self.SRC, self.TARGET)[0]["severity"], "low")

    def test_a_secret_is_reported_by_kind_and_place_and_its_value_is_never_kept(self):
        import code_tools
        value = "AKIAIOSFODNN7EXAMPLE"
        data = [{"rule": {"name": "AWS Access Key", "id": "kingfisher.aws.1"},
                 "finding": {"snippet": value, "path": "/workspace/source/config/prod.env", "line": 4, "validation": {"status": "Active Credential"}}},
                {"rule": {"name": "AWS Access Key", "id": "kingfisher.aws.1"},
                 "finding": {"snippet": value, "path": "/workspace/source/config/prod.env", "line": 9, "validation": {"status": "Not Attempted"}}},
                {"wrapper": {"matches": [{"rule": {"name": "Generic API Key"}, "finding": {"snippet": "abc", "path": "src/x.ts", "line": 1, "validation": {"status": "Inactive Credential"}}}]}}]
        found = code_tools.read_kingfisher(data, self.SRC, self.TARGET)
        self.assertEqual(len(found), 2)
        live = next(f for f in found if "AWS" in f["title"])
        self.assertEqual(live["severity"], "critical")
        self.assertEqual(live["asset"], self.TARGET + ":config/prod.env:4")
        self.assertIn("עדיין פעיל", live["he"]["title"])
        self.assertEqual(next(f for f in found if "Generic" in f["title"])["severity"], "high")
        self.assertNotIn(value, json.dumps(found))
        # The word stays in English, as a professional reads it.
        self.assertIn("secret", live["he"]["title"])
        # One JSON object a line is read too.
        lines = "\n".join(json.dumps(row) for row in data)
        self.assertEqual(len(code_tools.read_kingfisher(code_tools._parse_json_or_lines(lines), self.SRC, self.TARGET)), 2)

    def test_a_secret_in_tests_and_docs_is_a_sample_to_confirm_one_finding_for_all_its_places(self):
        import code_tools
        rule = {"name": "generic-credential-uri"}
        data = [{"rule": rule, "finding": {"snippet": "postgres://u:p@localhost/db", "path": f"/workspace/source/{path}", "line": 3,
                                           "validation": {"status": "Not Attempted"}}}
                for path in (".env.example", "apps/api/src/config.test.ts", "docs/api.he.md", "packages/q/src/clock.integration.test.ts")]
        data.append({"rule": rule, "finding": {"snippet": "postgres://admin:hunter2@db.prod/x", "path": "/workspace/source/apps/api/src/db.ts", "line": 9,
                                               "validation": {"status": "Not Attempted"}}})
        found = code_tools.read_kingfisher(data, self.SRC, self.TARGET)
        self.assertEqual(len(found), 2)
        sample = next(f for f in found if f["severity"] == "low")
        real = next(f for f in found if f["severity"] == "high")
        self.assertIn("לדוגמה", sample["he"]["title"])
        self.assertIn("(4)", sample["title"])
        self.assertIn("Credential URI", real["he"]["title"])
        self.assertEqual(real["asset"], self.TARGET + ":apps/api/src/db.ts:9")

    def test_a_rule_that_only_matches_tests_is_low(self):
        import code_tools
        data = {"results": [{"check_id": "x.session-hardcoded-secret", "path": f"/workspace/source/{path}", "start": {"line": 1},
                             "extra": {"severity": "ERROR", "message": "Hardcoded session secret.", "lines": "secret: 'x'"}}
                            for path in ("api/src/auth.test.ts", "e2e/tests/login.spec.ts")]}
        found = code_tools.read_opengrep(data, self.SRC, self.TARGET)[0]
        self.assertEqual(found["severity"], "low")
        self.assertIn("tests, examples or documentation", found["description"])

    def test_a_credential_for_the_developers_own_machine_is_a_sample(self):
        import code_tools
        rule = {"name": "generic-credential-uri"}
        data = [{"rule": rule, "finding": {"snippet": "postgresql://yalla:pw@localhost:5432/db", "path": "/workspace/source/.github/workflows/ci.yml", "line": 224,
                                           "validation": {"status": "Not Attempted"}}},
                {"rule": rule, "finding": {"snippet": "postgres://admin:hunter2@db.prod.internal/x", "path": "/workspace/source/src/db.ts", "line": 2,
                                           "validation": {"status": "Not Attempted"}}}]
        found = code_tools.read_kingfisher(data, self.SRC, self.TARGET)
        self.assertEqual(sorted(f["severity"] for f in found), ["high", "low"])
        self.assertNotIn("((", json.dumps(found, ensure_ascii=False))
        # The tool may give only the secret itself: the line it sits on says where it points.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "ci.yml").write_text("env:\n  DATABASE_URL: postgresql://yalla:pw@localhost:5432/db\n")
            only_value = [{"rule": rule, "finding": {"snippet": "pw", "path": f"{tmp}/ci.yml", "line": 2, "validation": {"status": "Not Attempted"}}}]
            self.assertEqual(code_tools.read_kingfisher(only_value, src, self.TARGET)[0]["severity"], "low")
        self.assertTrue(code_tools.is_sample_value("http://user:pw@127.0.0.1:8080"))
        self.assertFalse(code_tools.is_sample_value("postgres://a:b@db.acme.io/x"))

    def test_the_line_shown_hides_the_secret(self):
        import code_tools
        line = 'DATABASE_URL="postgres://admin:hunter2@db.prod:5432/app"'
        masked = code_tools.mask(line, "postgres://admin:hunter2@db.prod:5432/app")
        self.assertNotIn("hunter2", masked)
        self.assertIn("DATABASE_URL", masked)
        self.assertNotIn("hunter2", code_tools.mask("url = postgres://admin:hunter2@db/x"))

    def test_a_run_uses_what_is_installed_and_says_what_each_tool_did(self):
        import code_tools
        import subprocess as sp
        out = Path(TMP) / "tools-out"

        def run(command, **_kwargs):
            if command[0] == "opengrep":
                Path(command[command.index("--output") + 1]).write_text(json.dumps({"results": [
                    {"check_id": "8200.python.x", "path": "/workspace/source/a.py", "start": {"line": 1}, "extra": {"severity": "INFO", "message": "m"}}]}))
                return sp.CompletedProcess(command, 1, "", "")
            if command[0] == "osv-scanner":
                raise sp.TimeoutExpired(command, 5)
            return sp.CompletedProcess(command, 2, "", "boom\nkingfisher: bad flag")

        findings, did = code_tools.run_tools(self.SRC, out, self.TARGET, 5, which=lambda name: None if name == "nothing" else "/usr/bin/" + name, run=run)
        self.assertEqual(did["opengrep"], 1)
        self.assertEqual(did["osv-scanner"], "timed out")
        # Among findings of one severity a secret comes before risky code, and a library last.
        same = [{"severity": "high", "source": tool} for tool in ("osv-scanner", "opengrep", "kingfisher")]
        same.sort(key=lambda f: (code_tools.SEVERITY_ORDER.index(f["severity"]), code_tools.TOOL_ORDER.index(f["source"])))
        self.assertEqual([f["source"] for f in same], ["kingfisher", "opengrep", "osv-scanner"])
        self.assertIn("kingfisher: bad flag", did["kingfisher"])
        self.assertEqual(len(findings), 1)
        _, none = code_tools.run_tools(self.SRC, out, self.TARGET, 5, which=lambda name: None, run=run)
        self.assertEqual(set(none.values()), {"not installed"})

    def test_the_tools_mode_is_for_a_repository_and_needs_no_model_credit(self):
        import server
        self.assertEqual(server.validate(body(mode="tools"))["mode"], "tools")
        self.assertEqual(server.model_of(server.validate(body(mode="tools"))), "")
        with self.assertRaises(server.Refused):
            server.validate({"kind": "site", "target": "shop.example.com", "authorization": "We may test shop.example.com.",
                             "budgetUsd": 1, "minutes": 5, "mode": "tools"})

    def test_a_tools_job_with_no_tool_installed_fails_and_says_so(self):
        import server
        job = server.Job(server.validate(body(mode="tools")))
        server.run_job(job)
        self.assertEqual(job.status, "failed")
        self.assertIn("not installed", job.detail)
        self.assertEqual(job.cost, 0.0)
        self.assertFalse((job.dir / "source").exists())
        # Strix never ran.
        self.assertFalse((job.dir / "strix_runs").exists())


if __name__ == "__main__":
    unittest.main()


def test_last_words_of_a_failed_run_hide_keys_and_stay_short(tmp_path):
    log = tmp_path / "strix.log"
    log.write_text(
        "starting\n\x1b[31mError:\x1b[0m provider returned 404\n"
        "Authorization: Bearer sk-or-v1-abcdefgh12345678\n"
        "clone used ghs_ABCDEFGH12345678\n\n"
        "litellm.NotFoundError: no endpoints found matching your data policy\n"
    )
    words = server._last_words(log)
    assert "no endpoints found matching your data policy" in words
    assert "provider returned 404" in words and "\x1b" not in words
    assert "sk-or-v1" not in words and "ghs_ABCDEFGH" not in words
    assert len(server._last_words(log, limit=40)) <= 40
    assert server._last_words(tmp_path / "missing.log") == ""


class AddContextTest(unittest.TestCase):
    def test_lines_around_and_masks_near_a_secret(self):
        import code_tools
        tmp_path = Path(tempfile.mkdtemp())
        (tmp_path / "app.py").write_text("a = 1\nb = 2\nimport os\nDB = 'postgres://u:hunter22@db/x'\nAPI_KEY=abcdef123456\nc = 3\nd = 4\ne = 5\n")
        (tmp_path / "web.js").write_text("const x = 1;\nconst token = 'ghp_abcdefghijklmnop';\nrun(x);\n")
        findings = [
            {"code_locations": [{"file": "app.py", "start_line": 4, "snippet": "DB = '••••'"}]},
            {"code_locations": [{"file": "web.js", "start_line": 3, "snippet": "run(x);"}]},
        ]
        code_tools.add_context(findings, tmp_path)
        near = findings[0]["code_locations"][0]["context"]
        assert [line["line"] for line in near] == [1, 2, 3, 4, 5, 6, 7]
        assert near[3]["text"] == "DB = '••••'"
        assert "abcdef123456" not in near[4]["text"]
        plain = findings[1]["code_locations"][0]["context"]
        assert plain[2] == {"line": 3, "text": "run(x);"}
        assert "ghp_abcdefghijklmnop" not in plain[1]["text"]

