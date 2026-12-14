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
    "context": os.environ.get("STRIX_CONTEXT_MAX_TOKENS"),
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
        # It is told how much context it may fill.
        self.assertEqual(seen["context"], str(server.CONTEXT_MAX_TOKENS))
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
