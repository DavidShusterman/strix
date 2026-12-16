"""A code scan with tools only: no model reads the code, and nothing is spent.

Three tools that are already in the worker's image run over a clone:

  opengrep     patterns of risky code, with our own rule pack (worker/rules)
  osv-scanner  libraries the code depends on that have a known vulnerability
  kingfisher   secrets left in the code, and whether one is still live

Each tool's output is turned into findings of the shape the worker returns for
a review, so the platform stores and shows them the same way, each place with
the line of code it points at (`code_locations`, the AI review's shape). A
library or a secret carries its Hebrew for the customer's report (`he`), fixed
sentences from the tool's facts. A rule of risky code does not: what it means
depends on the code, so the platform writes it from the rule's message and the
lines (src/scanner/pentest-hebrew.ts).

A secret's value never leaves this module: a finding says which kind of secret,
where, whether it still works, and shows the line with the value masked. A
secret that only appears in tests, examples or documentation is reported apart,
as what it most likely is: a sample value to confirm, not a leak.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import exploitability

RULES = "/opt/opengrep-rules"
# Past this many findings of one tool the rest are counted, not listed.
MAX_PER_TOOL = 80
LOCATIONS_SHOWN = 8
# How many places of one finding carry their line of code, and how long a line may be.
EXCERPTS = 5
EXCERPT_CHARS = 220

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
TOOL_ORDER = ["kingfisher", "opengrep", "osv-scanner"]


def _id(tool: str, *parts: str) -> str:
    return f"{tool}:{hashlib.sha256('|'.join(parts).encode()).hexdigest()[:16]}"


def _finding(tool: str, key: tuple, severity: str, title: str, description: str, remediation: str,
             target: str, place: str, cwe: str, he: dict | None) -> dict:
    return {
        "id": _id(tool, *key), "source": tool, "severity": severity, "confidence": "Tool",
        "title": title, "description": description, "remediation": remediation, "poc": "",
        "asset": f"{target}:{place}" if place else target, "asset_type": "code", "cwe": cwe,
        "code_locations": [], "tags": ["code-tools", tool], **({"he": he} if he else {}),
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


def _line_of(source: Path, path: str, line) -> str:
    """The line of code a tool points at, read from the clone; empty when it cannot be read."""
    try:
        number = int(line)
    except (TypeError, ValueError):
        return ""
    if number < 1 or not path:
        return ""
    try:
        with (source / path).open(errors="replace") as fh:
            for index, text in enumerate(fh, start=1):
                if index == number:
                    return text.rstrip("\n")
    except OSError:
        return ""
    return ""


def _excerpt(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= EXCERPT_CHARS else flat[:EXCERPT_CHARS] + "…"


_QUOTED = re.compile(r"""(["'`])([^"'`]{4,})\1""")
_URI_PASSWORD = re.compile(r"(://[^:/@\s]+:)[^@\s]+(@)")


def mask(text: str, value: str = "") -> str:
    """A line with what could be a secret in it hidden: the value the tool found,
    a password inside an address, and any quoted string of four or more characters."""
    if value:
        text = text.replace(value, "••••")
    text = _URI_PASSWORD.sub(r"\1••••\2", text)
    return _QUOTED.sub(lambda m: f"{m.group(1)}••••{m.group(1)}", text)


def _location(path: str, line, snippet: str) -> dict:
    return {"file": path, "start_line": int(line) if str(line or "").isdigit() else None, "end_line": None,
            "snippet": snippet, "fix_before": None, "fix_after": None}


CONTEXT_LINES = 3
CONTEXT_CHARS = 160
_ANY_VALUE = re.compile(r"([:=]\s*)\S.*$")
_KEYED = re.compile(r"""((?:secret|token|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|credential)[A-Za-z_]*["']?\s*[:=]\s*)["']?[^\s"',;]{6,}["']?""", re.IGNORECASE)
_TOKENISH = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{12,}|xox[abp]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+)")


def add_context(findings: list[dict], source: Path) -> None:
    """Gives each location the lines around it, read from the clone, as an editor shows them:
    `context` = [{"line": n, "text": ...}], CONTEXT_LINES above and below. The located line is the
    snippet as it was (masked where it was). Around a masked line everything that looks like a
    value is masked too; elsewhere anything shaped like a key or a password in an address."""
    for finding in findings:
        for loc in finding.get("code_locations") or []:
            path, start = str(loc.get("file") or ""), loc.get("start_line")
            if not path or not isinstance(start, int) or start < 1 or loc.get("context"):
                continue
            try:
                with (source / path).open(errors="replace") as fh:
                    lines = fh.read().split("\n")
            except OSError:
                continue
            masked = "••••" in str(loc.get("snippet") or "")
            out = []
            for number in range(max(1, start - CONTEXT_LINES), min(len(lines), start + CONTEXT_LINES) + 1):
                text = lines[number - 1].rstrip()
                if masked:
                    # Around a secret: the line itself as the tool masked it, every value next to it hidden.
                    text = str(loc.get("snippet")) if number == start else _ANY_VALUE.sub(r"\1••••", mask(text))
                else:
                    text = _KEYED.sub(r"\1••••", _TOKENISH.sub("••••", _URI_PASSWORD.sub(r"\1••••\2", text)))
                out.append({"line": number, "text": text[:CONTEXT_CHARS] + ("…" if len(text) > CONTEXT_CHARS else "")})
            if out:
                loc["context"] = out


# Where a value is almost always a made-up example: tests, fixtures, examples, documentation.
_SAMPLE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|mocks?|examples?|samples?|docs?|e2e)(/|$)"
                     r"|\.(test|spec|integration\.test|e2e)\.[a-z0-9]+$|\.(md|mdx|rst|txt)$|\.env\.(example|sample|template)$|(^|/)\.env\.example$",
                     re.IGNORECASE)


def is_sample_place(path: str) -> bool:
    return bool(_SAMPLE.search(path or ""))


# A value that points at the developer's own machine or a documentation domain is not a credential in use.
_LOCAL_VALUE = re.compile(r"(@|//)(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[a-z0-9.-]*example\.(com|org|net))([:/]|$)", re.IGNORECASE)


def is_sample_value(value: str) -> bool:
    return bool(_LOCAL_VALUE.search(value or ""))


# Kingfisher's names for the kinds of secret, as a reader knows them. A kind not listed keeps the tool's name.
# Kingfisher's names for the kinds of secret, as a reader knows them, with a few words on what each is.
# A kind not listed keeps the tool's name.
SECRET_KINDS = {
    "generic-credential-uri": ("Credential URI", "כתובת חיבור שכוללת שם משתמש וסיסמה"),
    "curl-auth-header": ("Authorization header", "פרטי הזדהות בפקודת curl"),
    "generic-api-key": ("API key", ""),
    "generic-password": ("password", ""),
    "generic-secret": ("secret", ""),
    "jwt": ("JWT token", ""),
    "private-key": ("private key", ""),
}


def _kind_name(name: str) -> tuple[str, str]:
    key = name.strip().lower().replace(" ", "-").replace("_", "-")
    return SECRET_KINDS.get(key, (name, ""))


# ── opengrep ──────────────────────────────────────────────────────────────────

_OPENGREP_SEVERITY = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium", "INFO": "low", "LOW": "low"}


def read_opengrep(data: dict, source: Path, target: str) -> list[dict]:
    """One finding per rule, with the places it matched: a rule that fires in
    forty files is one thing to fix, not forty. Each of the first places carries
    its line of code. No Hebrew: the platform writes it from the message and the
    lines, since what a rule means depends on the code it matched."""
    by_rule: dict[str, list[dict]] = {}
    for result in data.get("results") or []:
        if isinstance(result, dict) and result.get("check_id"):
            by_rule.setdefault(str(result["check_id"]), []).append(result)
    findings = []
    for rule, results in by_rule.items():
        extra = results[0].get("extra") or {}
        metadata = extra.get("metadata") or {}
        severity = _OPENGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium")
        places, locations = [], []
        secretish = any(word in rule.lower() for word in ("secret", "password", "credential", "token", "key"))
        for result in results:
            path = _relative(result.get("path", ""), source)
            line = (result.get("start") or {}).get("line")
            place = path + (f":{line}" if line else "")
            if place in places:
                continue
            places.append(place)
            if len(locations) < EXCERPTS:
                text = str((result.get("extra") or {}).get("lines") or "").strip() or _line_of(source, path, line)
                if text and text != "requires login":
                    text = mask(text) if secretish else text
                    locations.append(_location(path, line, _excerpt(text)))
        name = rule.split(".")[-1].replace("-", " ").replace("_", " ")
        message = " ".join(str(extra.get("message") or "").split())
        # Only in tests, examples or documentation: worth a look, not urgent, and said so to whoever writes its Hebrew.
        only_samples = bool(places) and all(is_sample_place(place.rsplit(":", 1)[0]) for place in places)
        if only_samples:
            severity = "low"
            message = (message + " " if message else "") + "All matches are in tests, examples or documentation, not in code that runs in production."
        more = f" (and {len(places) - LOCATIONS_SHOWN} more)" if len(places) > LOCATIONS_SHOWN else ""
        listed = "\n".join(f"- {place}" for place in places[:LOCATIONS_SHOWN])
        finding = _finding(
            "opengrep", (rule,), severity, f"{name} ({len(places)} place{'s' if len(places) != 1 else ''})",
            f"{message}\n\nRule: {rule}\nMatched in:\n{listed}{more}", str(metadata.get("fix") or metadata.get("remediation") or ""),
            target, places[0] if places else "", _cwe(metadata.get("cwe")), None,
        )
        finding["code_locations"] = locations
        findings.append(finding)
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


def _bare(version: str) -> str:
    """A pnpm version without its peer suffix: 1.2.3(react@18) -> 1.2.3."""
    return str(version).split("(", 1)[0]


def _pnpm_dev_only(lock: dict) -> set[tuple[str, str]] | None:
    """The (name, version) pairs a pnpm lockfile installs only for development."""
    packages = lock.get("packages") or {}
    flagged = {key: value for key, value in packages.items() if isinstance(value, dict) and "dev" in value}
    if flagged:  # lockfile v5/v6: every package carries dev: true/false
        out = set()
        for key, value in flagged.items():
            if value.get("dev") is True:
                text = key.lstrip("/")
                if "@" in text[1:]:  # v6: name@1.2.3 or @scope/name@1.2.3(peer@1)
                    at = text.index("@", 1)
                    name, version = text[:at], text[at + 1:]
                else:  # v5: name/1.2.3
                    name, _, version = text.rpartition("/")
                out.add((name, _bare(version)))
        return out
    graph = lock.get("snapshots") or packages
    if not graph or not lock.get("importers"):
        return None

    def deps_of(node: dict | None) -> dict:
        node = node or {}
        return {**(node.get("dependencies") or {}), **(node.get("optionalDependencies") or {})}

    def walk(starts: list[tuple[str, str]]) -> set[str]:
        seen: set[str] = set()
        stack = [f"{n}@{v}" for n, v in starts]
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            for dep, ver in deps_of(graph.get(key)).items():
                ver = ver.get("version", "") if isinstance(ver, dict) else str(ver)
                if not ver.startswith(("link:", "file:")):
                    # An alias names its package: dep: real-name@1.2.3
                    stack.append(ver if "@" in _bare(ver)[1:] else f"{dep}@{ver}")
        return seen

    def starts(field: str) -> list[tuple[str, str]]:
        out = []
        for importer in (lock.get("importers") or {}).values():
            for dep, spec in ((importer or {}).get(field) or {}).items():
                ver = spec.get("version", "") if isinstance(spec, dict) else str(spec)
                if not ver.startswith(("link:", "file:")):
                    out.append((ver[:ver.index("@", 1)], ver[ver.index("@", 1) + 1:]) if "@" in _bare(ver)[1:] else (dep, ver))
        return out

    prod = walk(starts("dependencies") + starts("optionalDependencies"))
    dev = walk(starts("devDependencies")) - prod

    def pair(key: str) -> tuple[str, str]:
        at = key.index("@", 1)
        return key[:at], _bare(key[at + 1:])

    prod_pairs = {pair(k) for k in prod if "@" in k[1:]}
    return {pair(k) for k in dev if "@" in k[1:]} - prod_pairs


def _npm_dev_only(lock: dict) -> set[tuple[str, str]] | None:
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        return None
    out = set()
    for key, value in packages.items():
        if key and isinstance(value, dict) and value.get("dev") is True:
            out.add((value.get("name") or key.rsplit("node_modules/", 1)[-1], str(value.get("version") or "")))
    return out


def dev_only(lockfile: Path) -> set[tuple[str, str]] | None:
    """Libraries a lockfile installs only for development (tests, build tools),
    or None when it cannot tell. They do not run on the live site."""
    try:
        text = lockfile.read_text(errors="replace")
        if lockfile.name == "pnpm-lock.yaml":
            import yaml
            return _pnpm_dev_only(yaml.safe_load(text) or {})
        if lockfile.name == "package-lock.json":
            return _npm_dev_only(json.loads(text))
    except Exception:
        return None
    return None


def read_osv(data: dict, source: Path, target: str) -> list[dict]:
    """One finding per library and advisory. Aliases of one advisory (a CVE and
    its GHSA) are one finding, as osv-scanner groups them. A library installed
    only for development is low: it does not run on the site."""
    findings = []
    for result in data.get("results") or []:
        lockfile = _relative(((result.get("source") or {}).get("path")) or "", source)
        dev = dev_only(source / lockfile) if lockfile else None
        for entry in result.get("packages") or []:
            package = entry.get("package") or {}
            name, version = str(package.get("name") or ""), str(package.get("version") or "")
            groups_of_dep = [str(g) for g in entry.get("dependency_groups") or []]
            dev_lib = (bool(groups_of_dep) and all(g == "dev" for g in groups_of_dep)) or (dev is not None and (name, version) in dev)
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
                finding = _finding(
                    "osv-scanner", (name, version, advisory), "low" if dev_lib else severity, f"{advisory} in {name} {version}",
                    f"{summary}\n\nPackage: {name} {version} ({package.get('ecosystem') or 'unknown ecosystem'})\nAdvisories: {', '.join(names[:6])}\nDeclared in: {lockfile}"
                    + (f"\nInstalled only for development (tests, build tools); it does not run on the site. Advisory severity: {severity}." if dev_lib else ""),
                    f"Upgrade {name} to {fixed} or later." if fixed else f"Upgrade {name} to a version without this advisory.",
                    target, lockfile, "",
                    {
                        "title": f"ספרייה עם חולשה ידועה: {name} {version}" + (" (סביבת פיתוח)" if dev_lib else ""),
                        "what": f"הקוד משתמש בגרסה {version} של הספרייה {name}, שפורסמה בה חולשה ({advisory})."
                                + (" הספרייה מותקנת רק לפיתוח ולבדיקות (devDependencies) ולא רצה באתר עצמו." if dev_lib else ""),
                        "why": ("הסיכון הוא למחשבי המפתחים ולתהליך ה-build, לא לגולשים באתר. עדיין כדאי לעדכן, כי תוקף שמגיע לסביבת הפיתוח יכול להגיע משם לקוד ולסביבת הייצור." if dev_lib else
                                "חולשה שפורסמה מוכרת גם לתוקפים, ואפשר לנצל אותה בלי למצוא פרצה חדשה. לא בדקנו אם החלק הפגיע של הספרייה בשימוש אצלכם."),
                        "todo": f"לעדכן את {name} לגרסה {fixed} ומעלה." if fixed else f"לעדכן את {name} לגרסה שבה החולשה תוקנה.",
                    },
                )
                # The chosen CVE, so exploitability enrichment need not parse the title.
                if advisory.upper().startswith("CVE-"):
                    finding["cve"] = advisory.upper()
                if dev_lib:
                    finding["tags"].append("dev-only")
                findings.append(finding)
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
    """One finding per kind of secret, with every place it was found, and the
    places in tests, examples and documentation apart: there it is almost always
    a made-up value, and saying "rotate it" about a sample would be wrong. A live
    secret is never put with the samples. The value itself is not kept."""
    groups: dict[tuple, dict] = {}
    for node in _walk(data):
        rule, found = node.get("rule"), node.get("finding")
        if not isinstance(rule, dict) or not isinstance(found, dict):
            continue
        name = str(rule.get("name") or rule.get("id") or "secret")
        path = _relative(str(found.get("path") or found.get("file") or node.get("path") or ""), source)
        line = found.get("line") or found.get("start_line")
        status = str((found.get("validation") or {}).get("status") or "").lower()
        live = "active" in status and "inactive" not in status
        line_text = _line_of(source, path, line)
        sample = (is_sample_place(path) or is_sample_value(str(found.get("snippet") or "")) or is_sample_value(line_text)) and not live
        group = groups.setdefault((name, sample), {"name": name, "sample": sample, "live": False, "places": [], "locations": []})
        group["live"] = group["live"] or live
        place = path + (f":{line}" if line else "")
        if place in group["places"]:
            continue
        group["places"].append(place)
        if len(group["locations"]) < EXCERPTS:
            text = line_text
            if text:
                group["locations"].append(_location(path, line, _excerpt(mask(text, str(found.get("snippet") or "")))))
    findings = []
    for group in groups.values():
        name, places, live, sample = group["name"], group["places"], group["live"], group["sample"]
        kind, gloss = _kind_name(name)
        kind_said = f"{kind}, {gloss}," if gloss else kind
        count = len(places)
        files = len({place.rsplit(":", 1)[0] if place.rsplit(":", 1)[-1].isdigit() else place for place in places})
        in_files = "בקובץ אחד" if files == 1 else f"ב-{files} קבצים"
        listed = "\n".join(f"- {place}" for place in places[:LOCATIONS_SHOWN])
        more = f" (and {count - LOCATIONS_SHOWN} more)" if count > LOCATIONS_SHOWN else ""
        if sample:
            severity = "low"
            title_en = f"{name} in tests, examples or documentation ({count})"
            description = (f"Values of the kind \"{name}\" appear in tests, examples or documentation. They look like sample values, "
                           f"not credentials in use; confirm that none of them is real.\nFound in:\n{listed}{more}")
            remediation = "Confirm each value is a placeholder. A real one must be revoked, replaced, and moved out of the repository."
            he = {
                "title": f"ערכי התחברות לדוגמה בקבצי בדיקות ותיעוד ({kind})",
                "what": f"מצאנו {count if count > 1 else 'ערך אחד'}{' ערכים' if count > 1 else ''} מסוג {kind_said} {in_files}, "
                        "בקבצי בדיקות, דוגמאות, תיעוד או הגדרות לסביבת פיתוח מקומית (localhost). "
                        "לפי המיקום והתוכן הם נראים כמו ערכים לדוגמה ולא כמו secrets שבשימוש.",
                "why": "ערך לדוגמה לא מסכן את העסק. הסיכון הוא רק אם אחד מהם הוא בעצם סיסמה אמיתית שהועתקה לשם, ואז כל מי שרואה את הקוד יכול להשתמש בה.",
                "todo": "לעבור על המקומות שברשימה ולוודא שכולם ערכים מומצאים. אם אחד מהם אמיתי: לבטל אותו בשירות שהנפיק אותו, להנפיק חדש ולשמור אותו מחוץ לקוד.",
            }
        else:
            severity = "critical" if live else "high"
            title_en = f"{name} in the code ({count})" + (" (still active)" if live else "")
            description = (f"A secret of the kind \"{name}\" is written in the code. "
                           + ("The tool checked it against its service and it still works." if live else "The tool did not confirm that it still works.")
                           + f"\nFound in:\n{listed}{more}")
            remediation = ("Revoke the secret at the service that issued it, issue a new one, and keep it outside the repository "
                           "(an environment variable or a secret manager). Removing the line is not enough: the value stays in the repository's history.")
            he = {
                "title": f"secret מסוג {kind} שמור בקוד" + (" ועדיין פעיל" if live else ""),
                "what": f"בקוד עצמו, {in_files}, כתוב secret מסוג {kind_said} {'במקום אחד' if count == 1 else f'ב-{count} מקומות'}."
                        + (" בדקנו אותו מול השירות שהנפיק אותו, והוא עדיין עובד." if live else " לא בדקנו אם הוא עדיין עובד."),
                "why": "כל מי שיש לו גישה לקוד, עובד, קבלן או מי שהמאגר דלף אליו, יכול להשתמש ב-secret ולהיכנס לשירות בשמכם.",
                "todo": "לבטל את ה-secret בשירות שהנפיק אותו, להנפיק חדש ולשמור אותו מחוץ לקוד (משתנה סביבה או secret manager). "
                        "מחיקת השורה לא מספיקה: הערך נשאר בהיסטוריה של המאגר.",
            }
        finding = _finding("kingfisher", (name, "sample" if sample else "code"), severity, title_en, description, remediation,
                           target, places[0] if places else "", "CWE-798", he)
        finding["code_locations"] = group["locations"]
        findings.append(finding)
    return findings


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


def run_tools(source: Path, out: Path, target: str, seconds: int, which=shutil.which, run=subprocess.run,
              enrich=exploitability.enrich_findings) -> tuple[list[dict], dict]:
    """Runs every tool that is installed. Returns the findings, worst first, and
    what each tool did: a number of findings, or the reason it gave none. A tool
    that is missing or breaks does not stop the others. Findings that name a CVE
    are annotated with their real-world exploitability (EPSS, CISA KEV), and that
    reorders them within each severity; `enrich` is injected so a test can skip it."""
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
    # Annotate CVEs with real-world exploitability and reorder: worst first, and
    # within one severity an actively-exploited CVE first, then a secret before
    # risky code before a library, then higher EPSS. A list is read from the top.
    enrich(findings)
    return findings, did
