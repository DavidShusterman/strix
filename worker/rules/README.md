# 8200 Academy rule pack for Opengrep

Original static-analysis rules for [Opengrep](https://github.com/opengrep/opengrep)
(same rule syntax as Semgrep). 126 rules, each with a test fixture.

Licensed under Apache-2.0, copyright 8200 Academy (see `LICENSE`).

## Provenance

Every rule in this directory was written from scratch, from knowledge of the
vulnerability class and of the language / framework APIs involved. Nothing
was copied, adapted or paraphrased from `semgrep/semgrep-rules`,
`opengrep/opengrep-rules`, the Semgrep registry or any other third-party rule
pack. Only the public rule-syntax documentation was used as a reference.
Keep it that way: do not paste third-party rules into this directory.

## How it is used

The Strix reviewer runs the pack as a first pass over a customer repository
and then reads the code around every hit to confirm or dismiss it:

```sh
opengrep scan --config /opt/opengrep-rules --json <repo>
```

The rules therefore favour real, exploitable weaknesses and accept a moderate
false-positive rate, but they are tuned not to fire on ordinary safe code
(parameterised queries, literals, escaped output, placeholders).

Opengrep prefixes rule ids with the config path, so a finding from
`/opt/opengrep-rules/python/...` is reported as
`opt.opengrep-rules.python.8200.python.<name>`. Match on the `8200.` part.

## Layout

| Directory | Rules | Contents |
|---|---|---|
| `javascript/` | 32 | Node / Express / Next.js / React. Rules declare `languages: [javascript, typescript]` |
| `typescript/` | 2 | TypeScript-only frameworks (Angular, TypeORM) |
| `python/` | 35 | Flask / Django / generic Python, plus one template rule (`*.html`, `*.j2`, ...) |
| `php/` | 24 | plain PHP, WordPress, Laravel, plus one Blade template rule |
| `generic/secrets/` | 15 | regex rules for committed credentials and `.env` files |
| `generic/nginx/` | 4 | regex rules for nginx configuration files |
| `dockerfile/` | 6 | Dockerfile rules |
| `yaml/` | 8 | GitHub Actions workflows and docker-compose files |

Rules are grouped in small themed files. In each language directory:

- `request-input-taint.yaml` / `superglobal-taint.yaml`: taint-mode rules
  ("user input reaches sink"). Sources are `req.query/params/body/headers/cookies`,
  Koa `ctx.*`, Next.js `await request.json()` / `nextUrl.searchParams`;
  Flask `request.args/form/json/values/...`, Django `request.GET/POST/...`;
  PHP `$_GET/$_POST/$_REQUEST/$_COOKIE`, selected `$_SERVER` keys and Laravel
  `$request->input()`.
- `injection.yaml`: structural rules that flag the dangerous construction
  itself (SQL built by concatenation, `shell=True` with a dynamic command,
  `eval`, unsafe deserialisation, ...) when no request source is visible.
- `auth-crypto*.yaml`, `transport-session.yaml`, `framework-config.yaml`:
  JWT, password hashing, randomness, ciphers, TLS verification, cookies,
  CORS, CSRF, debug flags.

Every rule has `message` (what is wrong, why it is exploitable, the fix),
`severity`, `languages` and `metadata` with `cwe`, `owasp` (2021 category),
`confidence` (`high` / `medium` / `low`) and `category: security`.

## Tests

Each rule file has a fixture next to it with the same base name
(`injection.yaml` + `injection.py`; for YAML targets `docker-compose.yaml` +
`docker-compose.test.yaml`). A comment `ruleid: <id>` marks a line that must
match, `ok: <id>` a line that must not. Every rule has at least two of each.

Run the tests and validate the pack with the Opengrep binary in the worker
image:

```sh
docker run --rm --entrypoint sh -v "$PWD":/rules 8200-strix-worker:latest -c \
  'cd /rules && opengrep scan --test --config . . && opengrep scan --validate --config .'
```

Expected: `126/126: ✓ All tests passed` and
`Configuration is valid - found 0 configuration error(s), and 126 rule(s).`

### Fixtures are fake

All credentials in the fixtures (`generic/secrets/*.txt`, `*.env`, and the
`fixture-...` strings in code fixtures) are fake. They are built from repeated
`FAKE` / `fixture` filler so that they match the shape of a provider's key
format and can exercise the regexes, but none was ever issued by a provider.
Stripe and Slack keys have no rule here: GitHub's push protection refuses a test fixture in their real shape, and the dedicated secret scanners that run beside this pack (Kingfisher, Gitleaks) find them and check whether they are live.

The fixtures are deliberately vulnerable sample code. If you scan a
repository that contains this directory, exclude it (for example with a
`.semgrepignore` entry), otherwise the fixtures are reported as findings.

## Writing rules: things that bit us

- `opengrep scan --validate` does not accept YAML anchors/aliases, so shared
  source lists are written out in full in every taint rule.
- Use non-capturing groups `(?:...)` in `metavariable-regex`. A capturing
  group binds `$1`, and the same finding is then reported more than once.
- Quote any pattern that contains `: ` (object literals, PHP arrays) and
  write `pattern-regex` values as single-quoted YAML strings.
- A `metavariable-regex` on a metavariable that is only bound in one branch
  of a `pattern-either` silently kills the other branches; nest the regex
  inside the branch that binds it.
- `metavariable-regex` is anchored at the start of the matched text.

## Known gaps

- FastAPI / Starlette handler parameters, Flask route parameters and
  NestJS decorators are not taint sources.
- Taint tracking is intra-file. Input that passes through a helper in
  another module is only caught by the structural rules.
- Missing WordPress nonce / capability checks, missing authorisation in
  general, and "no helmet / no rate limit" style findings are out of scope.
- Vue `v-html`, Angular templates and Twig templates are not covered.
- `dockerfile.container-runs-as-root` looks at the whole file, not at the
  final build stage only.
- The secrets rules detect formats and names; they do not verify that a
  credential is live.
