"""A code scan with tools only: no model reads the code, and nothing is spent.

Three tools that are already in the worker's image run over a clone:

  opengrep     patterns of risky code, with our own rule pack (worker/rules)
  osv-scanner  libraries the code depends on that have a known vulnerability
  kingfisher   secrets left in the code, and whether one is still live

Each tool's output is turned into findings of the shape the worker returns for
a review, so the platform stores and shows them the same way. A finding carries
its Hebrew for the customer's report (`he`), written here from the tool's own
facts: these are fixed sentences about a library, a secret or a rule, and need
no model to phrase them.

A secret's value never leaves this module: a finding says which kind of secret,
in which file and on which line, and whether it still works.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

RULES = "/opt/opengrep-rules"
# Past this many findings of one tool the rest are counted, not listed.
MAX_PER_TOOL = 80
LOCATIONS_SHOWN = 8

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
TOOL_ORDER = ["kingfisher", "opengrep", "osv-scanner"]


def _id(tool: str, *parts: str) -> str:
    return f"{tool}:{hashlib.sha256('|'.join(parts).encode()).hexdigest()[:16]}"


def _finding(tool: str, key: tuple, severity: str, title: str, description: str, remediation: str,
             target: str, place: str, cwe: str, he: dict) -> dict:
    return {
        "id": _id(tool, *key), "source": tool, "severity": severity, "confidence": "Tool",
        "title": title, "description": description, "remediation": remediation, "poc": "",
        "asset": f"{target}:{place}" if place else target, "asset_type": "code", "cwe": cwe,
        "code_locations": [], "tags": ["code-tools", tool], "he": he,
    }


def _relative(path: str, source: Path) -> str:
    text = str(path)
    for prefix in (str(source) + "/", "/workspace/source/", "source/", "./"):
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def _cwe(value) -> str:
    first = value[0] if isinstance(value, list) and value else value
    text = str(first or "")
    if not text:
        return ""
    head = text.split(":")[0].strip()
    return head if head.upper().startswith("CWE-") else ""


# ── opengrep ──────────────────────────────────────────────────────────────────

_OPENGREP_SEVERITY = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium", "INFO": "low", "LOW": "low"}


def read_opengrep(data: dict, source: Path, target: str) -> list[dict]:
    """One finding per rule, with the places it matched: a rule that fires in
    forty files is one thing to fix, not forty."""
    by_rule: dict[str, list[dict]] = {}
    for result in data.get("results") or []:
        if isinstance(result, dict) and result.get("check_id"):
            by_rule.setdefault(str(result["check_id"]), []).append(result)
    findings = []
    for rule, results in by_rule.items():
        extra = results[0].get("extra") or {}
        metadata = extra.get("metadata") or {}
        severity = _OPENGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium")
        places = []
        for result in results:
            line = (result.get("start") or {}).get("line")
            places.append(_relative(result.get("path", ""), source) + (f":{line}" if line else ""))
        places = list(dict.fromkeys(places))
        name = rule.split(".")[-1].replace("-", " ").replace("_", " ")
        message = " ".join(str(extra.get("message") or "").split())
        more = f" (and {len(places) - LOCATIONS_SHOWN} more)" if len(places) > LOCATIONS_SHOWN else ""
        listed = "\n".join(f"- {place}" for place in places[:LOCATIONS_SHOWN])
        findings.append(_finding(
            "opengrep", (rule,), severity, f"{name} ({len(places)} place{'s' if len(places) != 1 else ''})",
            f"{message}\n\nRule: {rule}\nMatched in:\n{listed}{more}", str(metadata.get("fix") or metadata.get("remediation") or ""),
            target, places[0] if places else "", _cwe(metadata.get("cwe")),
            {
                "title": f"דפוס קוד מסוכן: {name}",
                "what": f"כלי סריקה מצא בקוד דפוס שמוכר כמסוכן, ב-{len(places)} {'מקום' if len(places) == 1 else 'מקומות'}.",
                "why": "דפוס כזה מוביל לעיתים קרובות לחולשה אמיתית. הכלי מזהה את הדפוס ולא מוכיח שאפשר לנצל אותו, ולכן צריך שמפתח יבדוק.",
                "todo": f"לבדוק את המקומות שברשימה ולתקן לפי ההסבר הטכני: {message}" if message else "לבדוק את המקומות שברשימה ולתקן.",
            },
        ))
    return findings


# ── osv-scanner ───────────────────────────────────────────────────────────────

def _score_severity(value) -> str | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else None


_WORD_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def _fixed_in(vulnerability: dict, package: str) -> str:
    fixed: list[str] = []
    for affected in vulnerability.get("affected") or []:
        if (affected.get("package") or {}).get("name") not in (None, package):
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    fixed.append(str(event["fixed"]))
    return fixed[-1] if fixed else ""


def read_osv(data: dict, source: Path, target: str) -> list[dict]:
    """One finding per library and advisory. Aliases of one advisory (a CVE and
    its GHSA) are one finding, as osv-scanner groups them."""
    findings = []
    for result in data.get("results") or []:
        lockfile = _relative(((result.get("source") or {}).get("path")) or "", source)
        for entry in result.get("packages") or []:
            package = entry.get("package") or {}
            name, version = str(package.get("name") or ""), str(package.get("version") or "")
            by_id = {str(v.get("id")): v for v in entry.get("vulnerabilities") or [] if v.get("id")}
            groups = entry.get("groups") or [{"ids": [vid]} for vid in by_id]
            for group in groups:
                ids = [str(i) for i in group.get("ids") or []]
                known = [by_id[i] for i in ids if i in by_id]
                if not name or not known:
                    continue
                names = list(dict.fromkeys(ids + [str(a) for a in group.get("aliases") or []] + [str(a) for v in known for a in v.get("aliases") or []]))
                advisory = next((n for n in names if n.startswith("CVE-")), names[0])
                severity = _score_severity(group.get("max_severity")) or next(
                    (_WORD_SEVERITY[str((v.get("database_specific") or {}).get("severity", "")).upper()] for v in known
                     if str((v.get("database_specific") or {}).get("severity", "")).upper() in _WORD_SEVERITY), "medium")
                fixed = next((f for f in (_fixed_in(v, name) for v in known) if f), "")
                summary = next((str(v.get("summary")) for v in known if v.get("summary")), "")
                findings.append(_finding(
                    "osv-scanner", (name, version, advisory), severity, f"{advisory} in {name} {version}",
                    f"{summary}\n\nPackage: {name} {version} ({package.get('ecosystem') or 'unknown ecosystem'})\nAdvisories: {', '.join(names[:6])}\nDeclared in: {lockfile}",
                    f"Upgrade {name} to {fixed} or later." if fixed else f"Upgrade {name} to a version without this advisory.",
                    target, lockfile, "",
                    {
                        "title": f"ספרייה עם חולשה ידועה: {name} {version}",
                        "what": f"הקוד משתמש בגרסה {version} של הספרייה {name}, שפורסמה בה חולשה ({advisory}).",
                        "why": "חולשה שפורסמה מוכרת גם לתוקפים, ואפשר לנצל אותה בלי למצוא פרצה חדשה. לא בדקנו אם החלק הפגיע של הספרייה בשימוש אצלכם.",
                        "todo": f"לעדכן את {name} לגרסה {fixed} ומעלה." if fixed else f"לעדכן את {name} לגרסה שבה החולשה תוקנה.",
                    },
                ))
    return findings


# ── kingfisher ────────────────────────────────────────────────────────────────

def _walk(node):
    """Every object in the tool's output, whatever it is nested in."""
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def _parse_json_or_lines(text: str):
    try:
        return json.loads(text)
    except ValueError:
        rows = []
        for line in text.splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows


def read_kingfisher(data, source: Path, target: str) -> list[dict]:
    """One finding per kind of secret and file. The value itself is not kept."""
    findings: dict[tuple, dict] = {}
    for node in _walk(data):
        rule, found = node.get("rule"), node.get("finding")
        if not isinstance(rule, dict) or not isinstance(found, dict):
            continue
        name = str(rule.get("name") or rule.get("id") or "secret")
        path = _relative(str(found.get("path") or found.get("file") or node.get("path") or ""), source)
        line = found.get("line") or found.get("start_line")
        status = str((found.get("validation") or {}).get("status") or "").lower()
        live = "active" in status and "inactive" not in status
        key = (name, path)
        if key in findings and not live:
            continue
        place = path + (f":{line}" if line else "")
        findings[key] = _finding(
            "kingfisher", key, "critical" if live else "high", f"{name} in {path or 'the repository'}" + (" (still active)" if live else ""),
            f"A secret of the kind \"{name}\" is written in the code at {place or 'an unknown place'}. "
            + ("The tool checked it against its service and it still works." if live else "The tool did not confirm that it still works."),
            "Revoke the secret at the service that issued it, issue a new one, and keep it outside the repository (an environment variable or a secret manager). Removing the line is not enough: the value stays in the repository's history.",
            target, place, "CWE-798",
            {
                "title": f"סוד שנשמר בקוד: {name}" + (" (עדיין פעיל)" if live else ""),
                "what": f"בקובץ {path or 'במאגר'} כתוב סוד מהסוג {name}." + (" בדקנו אותו מול השירות שלו והוא עדיין עובד." if live else ""),
                "why": "מי שרואה את הקוד, עובד, קבלן או מי שהמאגר דלף אליו, יכול להשתמש בסוד ולהיכנס לשירות בשמכם.",
                "todo": "לבטל את הסוד בשירות שהנפיק אותו, להנפיק חדש ולשמור אותו מחוץ לקוד (משתנה סביבה או מנהל סודות). מחיקת השורה לא מספיקה: הערך נשאר בהיסטוריה של המאגר.",
            },
        )
    return list(findings.values())


# ── running them ──────────────────────────────────────────────────────────────

def _commands(source: Path, out: Path) -> dict:
    return {
        "opengrep": (["opengrep", "scan", "--config", RULES, "--taint-intrafile", "--json", "--output", str(out / "opengrep.json"),
                      "--quiet", "--jobs", "4", "--timeout", "20", str(source)], out / "opengrep.json", read_opengrep),
        "osv-scanner": (["osv-scanner", "scan", "source", "-r", str(source), "--format", "json", "--output-file", str(out / "osv.json")],
                        out / "osv.json", read_osv),
        "kingfisher": (["kingfisher", "scan", str(source), "--format", "json", "--output", str(out / "kingfisher.json"), "--no-update-check"],
                       out / "kingfisher.json", read_kingfisher),
    }


def run_tools(source: Path, out: Path, target: str, seconds: int, which=shutil.which, run=subprocess.run) -> tuple[list[dict], dict]:
    """Runs every tool that is installed. Returns the findings, worst first, and
    what each tool did: a number of findings, or the reason it gave none. A tool
    that is missing or breaks does not stop the others."""
    out.mkdir(parents=True, exist_ok=True)
    findings: list[dict] = []
    did: dict = {}
    for tool, (command, result, read) in _commands(source, out).items():
        if not which(command[0]):
            did[tool] = "not installed"
            continue
        try:
            done = run(command, cwd=source, capture_output=True, text=True, timeout=seconds)
        except subprocess.TimeoutExpired:
            did[tool] = "timed out"
            continue
        except OSError as exc:
            did[tool] = f"did not start ({type(exc).__name__})"
            continue
        try:
            text = result.read_text(errors="replace")
        except OSError:
            # These tools exit with a non-zero code when they find something, so the code alone says nothing.
            last = ((done.stderr or "").strip().splitlines() or ["no output"])[-1]
            did[tool] = f"no output (exit {done.returncode}: {last[:160]})"
            continue
        try:
            data = _parse_json_or_lines(text) if tool == "kingfisher" else json.loads(text or "{}")
        except ValueError:
            did[tool] = "output could not be read"
            continue
        found = sorted(read(data, source, target), key=lambda f: SEVERITY_ORDER.index(f["severity"]))
        did[tool] = len(found)
        findings.extend(found[:MAX_PER_TOOL])
    # Worst first, and among equals a secret before risky code before a library: a list is read from the top.
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), TOOL_ORDER.index(f["source"])))
    return findings, did
