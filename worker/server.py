#!/usr/bin/env python3
"""8200 AI penetration-test worker.

Runs ONE Strix penetration test at a time, in this container, with no Docker
daemon (STRIX_RUNTIME_BACKEND=local). It exists so the test can run on a
Railway server. The same refusals as helpers/pentest.sh guard every job, plus
two that the server needs because, unlike the laptop, it has no closed network
around the sandbox:

  * the target must resolve to a public address (never this machine, a private
    network or *.railway.internal), unless PENTEST_ALLOW_INTERNAL_TARGET names
    that exact host (for a practice target);
  * a watchdog re-checks the target every 30 seconds and stops the run after
    three failures in a row, so a dead target cannot send the agent wandering.

Model and key come from the environment (STRIX_LLM, LLM_API_KEY), never from a
request, so they are not stored with the job or logged.

Endpoints (all but /health require header x-worker-key == $PENTEST_WORKER_KEY):
  GET  /health            -> 200 {"status":"ok","busy":bool}
  POST /jobs              -> 202 {"jobId":...}   body: target, authorization,
                             budgetUsd, minutes, mode(optional)
  GET  /jobs/<id>         -> 200 the job: status, and when done cost/findings
  GET  /jobs/<id>/findings-> 200 the findings JSONL (text)

One job at a time: a POST while a job runs is refused with 409.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

WORKSPACE = Path(os.environ.get("PENTEST_WORKSPACE", "/workspace/jobs"))
MODES = {"quick", "standard", "deep"}
WATCHDOG_SECONDS = 30
WATCHDOG_FAILS = 3


class Refused(Exception):
    """A job that must not start. The message is safe to return to the caller."""


def _host_port(target: str) -> tuple[str, str, int]:
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise Refused("the target must be an http or https address")
    host = parsed.hostname or ""
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", host):
        raise Refused(f"cannot read a host name from {target!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, parsed.scheme, port


def _authorises(auth_text: str, host: str) -> bool:
    # The host must appear as a name of its own: "shop.com" authorises neither
    # "myshop.com" nor "shop.com.evil.net"; a full stop right after it is only
    # allowed as the end of a sentence.
    pattern = re.compile(
        r"(^|[^A-Za-z0-9.-])" + re.escape(host) + r"([^A-Za-z0-9.-]|\.(?=[^A-Za-z0-9])|\.?$)",
        re.IGNORECASE,
    )
    return bool(pattern.search(auth_text))


def _resolved_addresses(host: str) -> list[ipaddress._BaseAddress]:
    out: list[ipaddress._BaseAddress] = []
    try:
        for info in socket.getaddrinfo(host, None):
            try:
                out.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
    except socket.gaierror:
        pass
    return out


def _is_public(addr: ipaddress._BaseAddress) -> bool:
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _check_target_allowed(host: str) -> None:
    allowed = {h.strip().lower() for h in os.environ.get("PENTEST_ALLOW_INTERNAL_TARGET", "").split(",") if h.strip()}
    if host.lower() in allowed:
        return
    if host.lower().endswith(".railway.internal"):
        raise Refused(f"{host} is an internal address; refusing")
    addrs = _resolved_addresses(host)
    if not addrs:
        raise Refused(f"{host} does not resolve")
    if any(not _is_public(a) for a in addrs):
        raise Refused(f"{host} resolves to a non-public address; refusing to scan inside the network")


def _target_answers(host: str, scheme: str, port: int) -> bool:
    # A real connection to the target's own port, from this container.
    try:
        with socket.create_connection((host, port), timeout=10):
            return True
    except OSError:
        return False


def validate(body: dict) -> dict:
    target = str(body.get("target", "")).strip()
    if not target:
        raise Refused("target is required")
    if "://" not in target:
        target = "https://" + target
    host, scheme, port = _host_port(target)

    auth = str(body.get("authorization", ""))
    if not auth.strip():
        raise Refused("authorization is required")
    if not _authorises(auth, host):
        raise Refused(f"the authorisation does not name {host}")

    budget = body.get("budgetUsd")
    try:
        budget = float(budget)
    except (TypeError, ValueError):
        raise Refused("budgetUsd must be a number of US dollars")
    if not (0 < budget <= 1000):
        raise Refused("budgetUsd must be between 0 and 1000")

    minutes = body.get("minutes")
    if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes <= 0:
        raise Refused("minutes must be a whole number greater than zero")
    if minutes > 720:
        raise Refused("minutes must be at most 720")

    mode = str(body.get("mode", "quick")).strip() or "quick"
    if mode not in MODES:
        raise Refused("mode must be quick, standard or deep")

    if not os.environ.get("STRIX_LLM") or not os.environ.get("LLM_API_KEY"):
        raise Refused("the worker has no model configured")

    _check_target_allowed(host)
    if not _target_answers(host, scheme, port):
        raise Refused(f"{target} does not answer; nothing was tested")

    return {"target": target, "host": host, "scheme": scheme, "port": port,
            "authorization": auth, "budget": budget, "minutes": minutes, "mode": mode}


class Job:
    def __init__(self, spec: dict):
        self.id = f"pt-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
        self.spec = spec
        self.dir = WORKSPACE / self.id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.status = "running"
        self.detail = ""
        self.started = time.time()
        self.ended: float | None = None
        self.cost: float | None = None
        self.findings: list[dict] = []
        self.proc: subprocess.Popen | None = None
        self._stop = threading.Event()

    def as_dict(self) -> dict:
        return {
            "jobId": self.id, "status": self.status, "detail": self.detail,
            "target": self.spec["target"], "mode": self.spec["mode"],
            "maxBudgetUsd": self.spec["budget"], "maxMinutes": self.spec["minutes"],
            "startedAt": datetime.fromtimestamp(self.started, timezone.utc).isoformat(),
            "endedAt": datetime.fromtimestamp(self.ended, timezone.utc).isoformat() if self.ended else None,
            "costUsd": self.cost, "findingsCount": len(self.findings),
            "findings": self.findings,
        }


def _scope(target: str) -> str:
    return (f"Test only {target}. Every other host, port and service is out of scope. "
            f"If {target} stops answering, stop and report that; do not look for another target. "
            f"Do not run any test that can take a service down.")


def _watchdog(job: Job) -> None:
    host, port = job.spec["host"], job.spec["port"]
    fails = 0
    deadline = job.started + job.spec["minutes"] * 60
    while not job._stop.wait(WATCHDOG_SECONDS):
        if job.proc is None or job.proc.poll() is not None:
            return
        if time.time() >= deadline:
            job.detail = f"stopped at the {job.spec['minutes']} minute limit"
            _terminate(job)
            return
        try:
            with socket.create_connection((host, port), timeout=10):
                fails = 0
        except OSError:
            fails += 1
            if fails >= WATCHDOG_FAILS:
                job.detail = "the target stopped answering; stopped so the test could not wander"
                _terminate(job)
                return


def _terminate(job: Job) -> None:
    proc = job.proc
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGINT)  # let Strix write its report
        try:
            proc.wait(timeout=60)
            return
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        try:
            proc.kill()
        except OSError:
            pass


def _collect(job: Job) -> None:
    runs = sorted((job.dir / "strix_runs").glob("*/"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not runs:
        return
    run = runs[0]
    try:
        meta = json.loads((run / "run.json").read_text())
        usage = meta.get("llm_usage") or {}
        job.cost = usage.get("cost", meta.get("cost"))
    except (OSError, ValueError):
        pass
    try:
        vulns = json.loads((run / "vulnerabilities.json").read_text())
    except (OSError, ValueError):
        return
    target = job.spec["target"].rstrip("/")
    out = job.dir / "findings.jsonl"
    with out.open("w") as fh:
        for v in vulns if isinstance(vulns, list) else []:
            endpoint = str(v.get("endpoint") or "")
            asset = (target + endpoint.split(",")[0]) if endpoint.startswith("/") else (endpoint or job.spec["target"])
            cwe = str(v.get("cwe") or "")
            if cwe and not cwe.startswith("CWE-"):
                cwe = "CWE-" + cwe
            finding = {
                "id": "strix:" + str(v.get("id", "")),
                "source": "strix",
                "severity": str(v.get("severity", "info")).lower(),
                "confidence": "Manual Review Required",
                "title": str(v.get("title", "")),
                "description": "\n\n".join(s for s in (str(v.get(k, "")) for k in ("description", "impact", "technical_analysis")) if s),
                "remediation": str(v.get("remediation_steps", "")),
                "poc": "\n\n".join(s for s in (str(v.get(k, "")) for k in ("poc_description", "poc_script_code")) if s),
                "asset": asset, "asset_type": "web", "cwe": cwe,
                "tags": ["pentest-ai", "needs-review"] + ([str(v["cve"])] if v.get("cve") else []),
            }
            fh.write(json.dumps(finding) + "\n")
            job.findings.append(finding)


def run_job(job: Job) -> None:
    spec = job.spec
    (job.dir / "authorization.txt").write_text(spec["authorization"])
    cmd = ["/app/.venv/bin/strix", "-n", "-t", spec["target"], "-m", spec["mode"],
           "--max-budget", str(spec["budget"]), "--instruction", _scope(spec["target"])]
    env = dict(os.environ, STRIX_RUNTIME_BACKEND="local", STRIX_DISABLE_PROXY="1")
    log = (job.dir / "strix.log").open("w")
    watch = threading.Thread(target=_watchdog, args=(job,), daemon=True)
    try:
        job.proc = subprocess.Popen(cmd, cwd=job.dir, stdout=log, stderr=subprocess.STDOUT, env=env)
        watch.start()
        code = job.proc.wait()
        job._stop.set()
        _collect(job)
        if "limit" in job.detail or "wander" in job.detail:
            job.status = "stopped"
        elif code == 0:
            job.status = "completed"
        else:
            job.status = "completed" if job.findings else "failed"
            if not job.detail:
                job.detail = f"strix exited with code {code}"
    except Exception as exc:  # noqa: BLE001 - report, never crash the server
        job.status = "failed"
        job.detail = f"{type(exc).__name__}: {exc}"
    finally:
        job._stop.set()
        log.close()
        job.ended = time.time()


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.jobs: dict[str, Job] = {}
        self.current: Job | None = None

    def start(self, spec: dict) -> Job:
        with self.lock:
            if self.current and self.current.status == "running":
                raise Refused("a penetration test is already running")
            job = Job(spec)
            self.jobs[job.id] = job
            self.current = job
        threading.Thread(target=run_job, args=(job,), daemon=True).start()
        return job


STATE = State()


class Handler(BaseHTTPRequestHandler):
    server_version = "8200-strix-worker"

    def _send(self, code: int, body: dict | str, ctype: str = "application/json"):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authed(self) -> bool:
        key = os.environ.get("PENTEST_WORKER_KEY", "")
        # No key set: the worker runs but accepts no job, so it can boot before
        # the operator adds the secret. A set key must match exactly.
        return bool(key) and self.headers.get("x-worker-key") == key

    def log_message(self, fmt, *args):  # quieter, and never logs bodies
        pass

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {
                "status": "ok",
                "configured": bool(os.environ.get("PENTEST_WORKER_KEY")) and bool(os.environ.get("LLM_API_KEY")),
                "busy": bool(STATE.current and STATE.current.status == "running"),
            })
            return
        if not self._authed():
            self._send(401, {"error": "unauthorized"})
            return
        m = re.fullmatch(r"/jobs/([A-Za-z0-9-]+)(/findings)?", self.path)
        if not m:
            self._send(404, {"error": "not found"})
            return
        job = STATE.jobs.get(m.group(1))
        if not job:
            self._send(404, {"error": "no such job"})
            return
        if m.group(2):
            path = job.dir / "findings.jsonl"
            self._send(200, path.read_text() if path.exists() else "", "application/x-ndjson")
        else:
            self._send(200, job.as_dict())

    def do_POST(self):
        if not self._authed():
            self._send(401, {"error": "unauthorized"})
            return
        if self.path != "/jobs":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("content-length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400, {"error": "body must be JSON"})
            return
        try:
            spec = validate(body)
            job = STATE.start(spec)
        except Refused as exc:
            code = 409 if "already running" in str(exc) else 400
            self._send(code, {"error": str(exc)})
            return
        self._send(202, {"jobId": job.id, "status": job.status})


def main():
    # The worker boots even before PENTEST_WORKER_KEY is set, so the operator can
    # add the secret after the first deploy. Until it is set, every job endpoint
    # answers 401 and nothing can run.
    if not os.environ.get("PENTEST_WORKER_KEY"):
        print("WARNING: PENTEST_WORKER_KEY is not set; refusing every job until it is", flush=True)
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"8200 strix worker listening on :{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
