# CrossForge modularization — migration notes

## What happened

`CrossForge.py` (11,244 lines / 90 classes) was mechanically decomposed into
the `crossforge/` package using the scripts in `migration/` (kept for
provenance, not part of the runtime):

1. `migration/_extract.py` — AST-routed every class/function into its target
   file per a name → file map (core / engines / modules / third_party).
2. `migration/_wire_imports.py` — auto-inserted the cross-module imports the
   split created.
3. `migration/_fix_orphans.py` — restored module-level constants (regexes,
   lookup tables) the class/function-only AST pass silently dropped, and
   wired them to their consumers.
4. `migration/_check_imports.py` — verifies every module in `crossforge/`
   imports cleanly; run it after any structural change.

On top of the mechanical split, several things were fixed or rebuilt, not
just moved:

- **`VictimContext`** (real HTTP login/session logic) was mis-bucketed into
  `core/models.py` by the first-pass map; relocated to
  `engines/victim/session_manager.py`.
- **`SemanticStateHasher`/`SemanticHasher`** relocated from
  `engines/analysis/state_hasher.py` to `core/hashing.py` to remove an
  upward `core → engines` dependency.
- Two runtime monkey-patches from the monolith (
  `CSRFTechniqueEngine.build_for_endpoint = _build_for_endpoint_v2` and
  `CSRFDetectionPipeline.run_v2 = _enhanced_pipeline_run`) were unified into
  proper methods in their classes instead of being ported as dangling
  patch assignments.
- A real `HTTPClient.post()` bug (`allow_redirects` passed twice →
  `TypeError` on every POST request) was found and fixed during the first
  live run against the test fixture — this was a pre-existing defect in the
  monolith, not something the migration introduced, and it silently broke
  Stage 4 against any POST endpoint.
- Several circular imports were resolved by dropping genuinely
  annotation-only cross-imports (safe under `from __future__ import
  annotations`): `core.http_client ↔ engines.analysis.csrf_token_analyzer ↔
  engines.analysis.confidence_engine ↔ modules.csrf_detection.detection_pipeline`,
  and `modules.reporting.report_builder ↔ third_party.legacy_http_forgery_engines`.

## New code (not ported — the spec required a different architecture)

Per `CROSSFORGE_Implementation.md`'s Victim/Attacker Engine split, the
monolith's server-side "dual-role" trust model (manually copying the
victim's cookies into forged requests) was **not** carried into the live
pipeline — it violates the spec's core rule that the browser, not the
agent, decides whether a cookie is attached cross-origin. It is preserved
for reference only in `third_party/legacy_http_forgery_engines.py` and is
not imported by anything in `crossforge/`.

Built fresh instead:

- `engines/victim/browser_manager.py` — `VictimBrowserEngine`: a real
  Playwright context, seeded either from an HTTP-authenticated session
  (`victim_login_mode: http`) or via an actual in-browser login flow
  (`victim_login_mode: browser`).
- `engines/attacker/origin_server.py` — `AttackerOriginServer`: a real,
  isolated local HTTP origin that serves generated cross-origin PoC pages
  (form auto-submit / GET navigation / `<img>` / `fetch(mode:'no-cors')`)
  and records what it observes. Never given the victim's session.
- `modules/validation/cross_origin_validator.py` — Stage 06: drives
  baseline → natural-noise control → real browser navigation to the
  attacker origin → post-state comparison → CONFIRMED / PROTECTED /
  INCONCLUSIVE. `POTENTIAL` is assigned upstream by the orchestrator to
  Stage-4 candidates that never reach this validator (browser validation
  disabled, or `max_browser_confirmations` budget exhausted).
- `core/config.py` — loads `config/{settings,scope,policies}.yaml`,
  merges CLI overrides, and enforces `ScopeGuard` (Stage 01).
- `core/orchestrator.py` + `crossforge/main.py` — the central orchestrator
  and the `crossforge` CLI (`crossforge --target <url>`).

## Verified end-to-end

- All 58 files under `crossforge/` import cleanly
  (`python3 migration/_check_imports.py`).
- `crossforge --target http://127.0.0.1:5000/` runs all seven stages
  against `tests/vulnerable_labs/test_server.py` (ported from the
  XSRFProbe dump in the original zip) and produces a real HTML + JSON
  report.
- `AttackerOriginServer` serves a PoC page and records the observed
  request.
- `VictimBrowserEngine` launches Playwright, seeds cookies from an
  authenticated `requests.Session`, navigates, and reads back sanitized
  cookie metadata.

- A full Stage 06 CONFIRMED/PROTECTED run against a real login
  form + a real state-changing/state-readable endpoint pair
  (`tests/vulnerable_labs/realistic_app.py`, built for this): the
  vulnerable endpoint correctly classifies CONFIRMED and the
  token-protected one correctly classifies PROTECTED. Regression-tested in
  `tests/integration/test_stage06_browser_validation.py`.

### Bug found and fixed during that live run

`CrossOriginValidator` was misclassifying the PROTECTED endpoint as
INCONCLUSIVE. Root cause: `VictimBrowserEngine.wait()` used plain
`time.sleep()` to let the auto-submitting PoC's delayed form submission
complete. Playwright's **sync API** only dispatches queued browser-side
events (navigation, request, response) when the Python side makes another
Playwright call — a bare `time.sleep()` blocks that dispatch loop
entirely, so a navigation the browser had already completed in the
background wasn't observable (`current_url()` still showed the attacker
origin) until *something else* finally called into Playwright again. Fixed
by:

- `VictimBrowserEngine.wait()` now uses `page.wait_for_timeout()` instead
  of `time.sleep()`, so Playwright's event queue keeps draining during the
  pause.
- Added `VictimBrowserEngine.wait_for_navigation_away()`: actively polls
  (via `wait_for_timeout`, not `sleep`) for the top-level frame to leave
  the attacker's PoC URL, instead of guessing a fixed settle time.
- Added `VictimBrowserEngine.track_responses()` / `tracked_responses()`:
  records every response the page observes, so Stage 06 can confirm the
  cross-origin request reached the target even for techniques
  (`<img>`, `fetch(mode:'no-cors')`) that never navigate the top frame
  away from the attacker origin at all — `current_url()` is structurally
  unusable as evidence for those.
- `CrossOriginValidator._reached_target()` now checks both signals
  (post-navigation URL, or a tracked response matching the target
  origin+path) instead of relying on `current_url()` alone.

## Deliberately excluded from the live tree (per the earlier code review)

Not copied into `crossforge/`: `CSRF-vulnerability-detection-master`
(unrelated toy script), `CSRF_Attender` (deprecated Burp legacy API,
compiled `.class` files), the unattributed PHP CSRF tester, and
`node-backend`/`client` (a separate MERN app, not an agent module). These
remain in the original zip if you want to pull a specific idea from them
later, but none of them should be wired into this pipeline as-is.

## Dead-code cleanup pass (41 files)

Every extracted file carried a verbatim copy of the monolith's full
top-of-file preamble (box-drawing banner, `VERSION`/`TOOL_NAME`/`BANNER`,
the §3 console-layer globals) ahead of its real content — ~120-140 dead
lines per file, in 41 of the 63 modules. Stripped it down to one real
definition in `core/logging_utils.py`, importing `TOOL_NAME`/`VERSION` from
there in the two files that genuinely referenced them
(`core/models.py`'s `ScanHandoff.tool` default,
`modules/reporting/handoff_serializer.py`'s SARIF/handoff metadata); the
archival-only `third_party/legacy_http_forgery_engines.py` keeps a local
`_VERBOSE` constant since it's never imported by the live pipeline.

That preamble turned out to also be carrying the §1 stdlib imports
(`Enum`, `dataclass`, `typing`, `requests`, etc.) and, in several files,
constants `_fix_orphans.py` had placed right where the preamble sat
(`_STATE_CHANGE_METHODS`, `_AUTH_SUCCESS_RE`/`_AUTH_FAIL_RE`,
`_TOKEN_FIELD_NAMES`, `_USER_AGENTS`, and others) — an indiscriminate strip
broke every one of those files. Recovered by: reinstating the real §1
stdlib-imports block (sourced from `migration/_source_CrossForge.py`,
the untouched original monolith) in all 41 files, then re-running
`migration/_fix_orphans.py`'s constant-placement logic (pointed at the
live `crossforge/` tree) to restore the dropped constants. One ordering
bug surfaced in `core/utils.py` and `core/logging_utils.py`, where a
restored constant block had landed *before* `from __future__ import
annotations` (a `SyntaxError`, since that import must be the first
statement) — moved both below their file's imports. Verified with
`migration/_check_imports.py` (63/63 clean) and the full test suite
(4/4 passing, including the Stage 06 browser-validation integration test)
plus a live CLI run (`crossforge --target http://127.0.0.1:5000/`)
afterward.

## Stage 02 discovery was only ever StaticCrawler — fixed (2026-12-03)

A real run against a JS-rendered SPA/API dashboard (no server-rendered
`<form>` elements at all) crawled the root page, found 0 forms, and
finished the entire seven-stage assessment in well under a second,
reporting 0 endpoints and 0 findings. Root cause: `core/orchestrator.py`'s
`stage02_reconnaissance` called `StaticCrawler` alone. `SPADiscoveryEngine`
(`modules/reconnaissance/spa_discovery.py`), `JSMiningIntegrator`
(`modules/reconnaissance/js_miner.py`), `OpenAPISpecParser`
(`modules/reconnaissance/openapi_parser.py`), and `ExternalEndpointLoader`
(`modules/endpoint_discovery/external_loader.py`) all already existed as
built, independently-working modules — but the only place that actually
chained them together was `_phase1_discovery` in the **excluded** legacy
orchestrator (`third_party/legacy_http_forgery_engines.py`), which never
got carried into the real pipeline during the original decomposition
(only a couple of breadcrumb comments in `static_crawler.py` survived,
pointing at logic that no longer existed anywhere live).

Fixed by porting `_phase1_discovery`'s discovery-chaining logic (not its
cookie-forging code, which this file has none of) into
`stage02_reconnaissance`: optional external endpoint file → static form
crawl → SPA-marker detection with JS-bundle mining + OpenAPI/Swagger spec
probing + common-REST-path probing as a fallback whenever the form crawl
comes back thin or empty → merge/normalize/rank via `EndpointNormalizer`
→ keep state-changing methods plus any GET that heuristically changes
state (`is_state_changing_get`). Verified against a minimal SPA fixture
(React-style shell + JS-mined `/api/*` routes, no forms): went from 0
discovered endpoints to 6. Regression-tested in
`tests/integration/test_spa_discovery_fallback.py`.

## Real-world targets were silently blocked by scope.yaml + missing human-approval gate (2026-12-03)

Two separate issues surfaced from the first real (non-localhost) test run,
against a public JS SPA target:

1. **`config/scope.yaml` shipped with `allowed_origins: ["127.0.0.1"]`
   hardcoded** — a leftover from testing CrossForge itself against local
   fixtures during development. `ScopeGuard.__init__` already had the
   right fallback (`if not allowed_origins: auto-scope to --target's own
   host`), but the shipped file's non-empty list defeated it, so *every*
   real target failed Stage 01 with a generic "add it to scope.yaml"
   error — including for a target the operator explicitly named on the
   command line. Fixed: `allowed_origins` now ships empty, restoring the
   intended "scope follows `--target`" default; set it explicitly only
   when an engagement spans more than one host.
2. **`require_human_approval` (scope.yaml) was loaded by `ScopeGuard` but
   never actually checked anywhere** — spec section 8 requires a human
   approval gate before active, state-changing validation, and Stage
   05/06 is exactly the stage that fires real forged cross-origin
   requests through a live, authenticated victim session. Fixed: added
   `CrossForgeOrchestrator._confirm_active_validation()`, called right
   before Stage 05/06 proceeds. Honors `require_human_approval`;
   interactive runs get a plain-language confirmation prompt describing
   what's about to happen; a non-interactive run (no TTY — scheduled/
   headless) safely declines rather than blocking forever or silently
   proceeding; `--yes`/`-y` (`cfg.assume_yes`) is the explicit opt-out for
   a pre-authorized or scheduled engagement. Declining degrades
   gracefully to POTENTIAL-only, same as browser validation being
   disabled. Regression-tested in `tests/unit/test_human_approval_gate.py`
   (6 tests: gate-off, `--yes`, no-TTY decline, explicit yes/no at the
   prompt, EOF/interrupt).

Verified live: scope validation now passes for a real external target
(previously hard-blocked); the new gate correctly declines without
hanging when stdin isn't a TTY, and correctly proceeds (3/3 PROTECTED) with
`--yes` against `tests/vulnerable_labs/realistic_app.py`.

## Full seven-stage wiring audit (2026-12-03)

Confirmed, reading `core/orchestrator.py` end to end, that all seven
stages are real, non-stub, and called in order by `run()`:

- **01** `stage01_scope_validation` — `ScopeGuard.check()` + environment
  sanity check; raises `ScopeViolation` (caught by `main.py`, exit code 2).
- **02** `stage02_reconnaissance` — static form crawl → SPA/JS/OpenAPI/REST
  fallback (this session's fix, see above) → `EndpointNormalizer`.
- **03** `stage03_victim_authentication` — `VictimContext` HTTP login, then
  (if `browser_validation`) seeds or replays that session into a real
  `VictimBrowserEngine`.
- **04** `stage04_detection` — `CSRFDetectionPipeline` + per-candidate
  `TokenEnforcementValidator` (wired 2026-12-02).
- **05/06** `stage05_06_validate` — human-approval gate (this session) →
  `AttackerOriginServer` + `CrossOriginValidator` → CONFIRMED/PROTECTED/
  INCONCLUSIVE (fixed 2026-12-01/02) for whatever didn't get gated out;
  everything else stays POTENTIAL.
- **07** `stage07_reporting` — `CrossEndpointCorrelator` (wired
  2026-12-02) + `ClientReportBuilder` → HTML + JSON handoff report.

Nothing left silently unwired in the main loop. What's still **not** in
the live pipeline is deliberate, not an oversight: the legacy server-side
cookie-forging exploit-chain logic in `third_party/legacy_http_forgery_engines.py`
(excluded per the spec's Victim/Attacker Engine architecture, so
`chains=[]` in the report stays empty by design).

## In-tree crawler replaced with hellhound-spider; CLI restructured (2026-12-04)

Two changes requested together, verified together:

1. **Discovery front-end.** The old in-tree `StaticCrawler` (server-rendered
   `<form>` extraction only) is gone. Stage 02 now runs
   `modules/reconnaissance/hellhound_adapter.py`, a thin adapter around the
   external, independently pip-installable `hellhound-spider` package
   (PyPI: `hellhound-spider`, CLI: `spider`,
   https://github.com/projecthellhound/Hellhound-Spider). It is declared as
   a normal dependency in `requirements.txt` and `pyproject.toml`
   (`hellhound-spider>=14.5`) — not vendored as a file inside this repo —
   so `pip install -r requirements.txt` / `pip install crossforge` installs
   it into the environment the normal way, and `pip install -U
   hellhound-spider` (or `crossforge --update-spider`, a convenience
   wrapper around the same command) upgrades it independently of
   CrossForge's own release cadence. CrossForge's own
   SPA/JS-miner/OpenAPI modules still run afterward as a supplementary
   merge pass (deduped by `Endpoint.key`) — cheap insurance if
   hellhound-spider is unavailable or its noise filter drops something
   these catch — not as the primary source anymore. If `spider` isn't on
   `PATH`, Stage 02 raises `HellhoundSpiderUnavailable` with an actionable
   message rather than silently returning zero endpoints (the thing that
   would otherwise reproduce the old "0 endpoints in 0.5s" bug under a
   new name).
2. **CLI presentation.** `core/console_ui.py` is a new presentation layer,
   structured after a provided enterprise-console template (boxed hero
   banner, a pipeline-overview strip, a boxed header/footer per stage with
   OBJECTIVE/FOCUS/CONTROL lines, a findings register panel, a telemetry
   closeout panel) but adapted so every value printed is real: no
   synthetic findings, no fixed-schedule animated progress bar, real
   per-stage elapsed time. `core/orchestrator.py`'s `run()` now drives it.

**Bug found and fixed during verification, not by the user:**
`console_ui.py` ships a `stage_header_combined(5, 6)` method specifically
because Stage 05 and Stage 06 share one orchestrator method and one
human-approval gate and were meant to render as a single box — its own
docstring says so. But `stage05_06_validate()` was still calling
`stage_header(5)` then `stage_header(6)` separately, and `run()` printed
two separate `OUTPUT` footer lines for them — i.e. the exact "two boxes
printed back to back, then both footers together" bug the combined method
exists to prevent, just never wired in. Fixed: `stage05_06_validate()` now
calls `stage_header_combined(5, 6)`, and `run()` prints one footer for the
pair instead of two.

Verified live:
- `pip index versions hellhound-spider` / `pip download` confirm the
  package is real and resolvable (14.6 available, 14.5+ required).
- Full suite: 36/36 passing; `migration/_check_imports.py`: 64/64 clean.
- Live run against `tests/vulnerable_labs/realistic_app.py` with
  `--username victim --password hunter2 --auth-url .../login --yes`:
  hellhound-spider invoked as a real subprocess, SPA/REST-probe fallback
  supplemented it, Stage 03 authenticated, Stage 04 flagged 4 candidates,
  Stage 05/06 rendered as a single combined box with one footer line, ran
  real browser-mediated validation and classified all 4 as PROTECTED, and
  Stage 07 produced the HTML/JSON report — all through the new
  console-ui pipeline end to end.

## Still open

- Port the `burp/pocs/*.java` HTML PoC templates' technique coverage into
  `origin_server.build_html_poc` (currently a clean from-scratch
  implementation covering form/GET/img/fetch, not a port).
- `tests/unit/` now covers the smoke suite, token-analyzer matching, and
  workflow-mapper token exclusion; `tests/integration/` has the Stage 06
  CONFIRMED/PROTECTED test. Still needed: detection-pipeline scoring
  tests and scope-guard enforcement tests.
- ~~Integrate XSRFProbe's word-boundary token-name matching
  (`xsrfprobe/modules/Token.py`, `xsrfprobe/files/paramlist.py`) into
  `engines/analysis/csrf_token_analyzer.py`~~ — **done.**
  `is_csrf_field()`/`_is_csrf_name_match()` (ported, with attribution, from
  XSRFProbe's `Token.py`/`paramlist.py`) are wired into `_extract_tokens()`
  as the primary passive-detection matcher. Closing this out fully also
  meant following the three other call sites that still used only the
  old, narrow `_TOKEN_FIELD_NAMES` exact-match set:
  - `engines/victim/session_manager.py`'s login flow now posts a
    discovered CSRF token under its *actual* field name
    (`TokenAnalysis.field_name`) first, falling back to spraying
    `_TOKEN_FIELD_NAMES` as before — previously it discarded the real
    field name entirely and only ever guessed.
  - `modules/reconnaissance/workflow_mapper.py`'s `_infer_base_data` (which
    builds the baseline form data Stage 05/06 submit, excluding token
    fields so they aren't corrupted with a placeholder value) now also
    excludes on `is_csrf_field()`, not just the fixed name set — e.g.
    Drupal's `form_build_id` or ASP.NET's `__RequestVerificationToken`
    were previously *not* excluded and would have been baselined with a
    garbage `"csrftest"` value. Fixing this surfaced a second,
    independent pre-existing bug: `if m_iter:` on a `re.finditer()` result
    is always `True` (iterator objects are truthy regardless of match
    count), so the BeautifulSoup fallback branch was permanently dead
    code; fixed by materializing to a list first.
  - `core/models.py`'s `ScanConfig.__post_init__` (operator-supplied
    `token_field_names`) referenced `_TOKEN_FIELD_NAMES` with **no import
    of it at all** — a latent `NameError` that had just never fired
    because `token_field_names` defaults to empty. Fixed with a deferred
    import (avoids a real circular import: `csrf_token_analyzer` imports
    `ScanConfig` from this module) and now also registers the custom
    names with the word-boundary matcher via the new
    `register_custom_token_names()`, so an operator's own field name gets
    full high-confidence treatment, not just plain membership.
  All regression-tested in `tests/unit/test_token_analyzer_matching.py`
  and `tests/unit/test_workflow_mapper_token_exclusion.py`.
- ~~`ClientReportBuilder.build()` is called with empty `correlations`,
  `chains`, and `enforcement` lists~~ — **done.** `core/orchestrator.py` now
  runs `TokenEnforcementValidator` on every Stage 04 candidate (direct
  proof of server-side token/Origin/SameSite enforcement via the existing
  `HTTPClient`, distinct from Stage 06's browser-mediated confirmation;
  respects `cfg.passive_validation_mode`) and feeds the accumulated
  `ServerEnforcementResult`s into the report as `enforcement=`; Stage 07
  now registers every finding with `CrossEndpointCorrelator` and passes
  its output as `correlations=`. Verified live: all 8 candidates against
  `tests/vulnerable_labs/test_server.py` get a "Token Status / SameSite
  Check / Origin Check" row in the HTML report's enforcement tab.
  `chains=[]` remains intentional (legacy dual-role exploit-chain logic,
  not wired — see above), not an open gap.
