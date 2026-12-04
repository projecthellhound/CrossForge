"""
core/orchestrator.py

The Central Orchestrator (spec section 2A): drives all seven assessment
stages end to end, owns the assessment lifecycle and event history, and is
the only thing main.py talks to directly.
"""
from __future__ import annotations

import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from crossforge.core.authorization_guard import SafetyGuardrails
from crossforge.core.config import ScopeGuard, ScopeViolation, load_config, load_policies, load_scope_guard
from crossforge.core.hashing import SemanticStateHasher
from crossforge.core.http_client import AdaptiveBudgetManager, HTTPClient
from crossforge.core.console_ui import ConsoleUI
from crossforge.core.logging_utils import err, info, ok, warn
from crossforge.core.models import (
    BrowserValidationVerdict, Endpoint, FindingType, HandoffFinding, ScanConfig,
    ScanHandoff, Severity, VerificationGrade,
)

from crossforge.engines.analysis.confidence_engine import CSRFLearningMemory
from crossforge.engines.analysis.csrf_token_analyzer import CSRFBaselineCollector
from crossforge.engines.attacker.origin_server import AttackerOriginServer
from crossforge.engines.attacker.scenario_generator import CSRFTechniqueEngine
from crossforge.engines.victim.browser_manager import VictimBrowserEngine
from crossforge.engines.victim.session_manager import VictimContext

from crossforge.modules.csrf_detection.detection_pipeline import CSRFDetectionPipeline
from crossforge.modules.endpoint_discovery.endpoint_normalizer import EndpointNormalizer, is_state_changing_get
from crossforge.modules.endpoint_discovery.external_loader import ExternalEndpointLoader
from crossforge.modules.reconnaissance.js_miner import JSMiningIntegrator
from crossforge.modules.reconnaissance.openapi_parser import OpenAPISpecParser
from crossforge.modules.reconnaissance.spa_discovery import SPADiscoveryEngine
from crossforge.modules.reconnaissance.hellhound_adapter import HellhoundSpiderAdapter, HellhoundSpiderUnavailable
from crossforge.modules.reconnaissance.target_profiler import CSRFTargetProfiler
from crossforge.modules.reporting.handoff_serializer import HandoffSerializer
from crossforge.modules.reporting.report_builder import ClientReportBuilder
from crossforge.modules.validation.cross_origin_validator import CrossOriginValidator
from crossforge.modules.validation.token_enforcement_validator import TokenEnforcementValidator
from crossforge.modules.validation.workflow_analyzer import CrossEndpointCorrelator


@dataclass
class AssessmentEvent:
    assessment_id: str
    ts: str
    stage: str
    engine: str
    event_type: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    status: str = "ok"


class CrossForgeOrchestrator:
    """One instance = one assessment run against one target."""

    def __init__(self, target: str, cli_overrides: Optional[Dict[str, Any]] = None):
        self.cfg: ScanConfig = load_config(target, cli_overrides)
        self.scope: ScopeGuard = load_scope_guard(target)
        self.policies: Dict[str, Any] = load_policies()
        self.assessment_id = self.cfg.scan_id
        self.started_at = datetime.now(timezone.utc)
        self.events: List[AssessmentEvent] = []
        self.console = ConsoleUI(quiet=self.cfg.quiet)
        self._durations: Dict[int, float] = {}

        os.makedirs(self.cfg.output_dir, exist_ok=True)
        self.audit_path = os.path.join(self.cfg.output_dir, self.cfg.audit_file)
        self.guard = SafetyGuardrails(self.cfg, self.audit_path)

        self.endpoints: List[Endpoint] = []
        self.detection_results: Dict[str, Any] = {}        # endpoint.key -> DetectionResult
        self.browser_results: Dict[str, Any] = {}           # endpoint.key -> BrowserValidationResult
        self.enforcement_results: List[Any] = []            # TokenEnforcementValidator.ServerEnforcementResult
        self.findings: List[HandoffFinding] = []

        self._victim_ctx: Optional[VictimContext] = None
        self._browser: Optional[VictimBrowserEngine] = None
        self._attacker: Optional[AttackerOriginServer] = None

    # ------------------------------------------------------------------ #
    def _emit(self, stage: str, engine: str, event_type: str, **metadata) -> None:
        self.events.append(AssessmentEvent(
            assessment_id=self.assessment_id, ts=datetime.now(timezone.utc).isoformat(),
            stage=stage, engine="orchestrator" if engine == "" else engine,
            event_type=event_type, metadata=metadata,
        ))

    # ------------------------------------------------------------------ #
    # Stage 01 — Target Initialization & Scope Validation
    # ------------------------------------------------------------------ #
    def stage01_scope_validation(self) -> None:
        self.console.stage_header(1)
        try:
            self.scope.check(self.cfg.target, "GET")
        except ScopeViolation as e:
            err(f"Scope validation failed: {e}")
            raise
        self.guard.verify_environment()
        self._emit("01", "", "TARGET_VALIDATED", target=self.cfg.target, scan_id=self.assessment_id)
        ok(f"Target validated. Assessment ID: {self.assessment_id}")

    # ------------------------------------------------------------------ #
    # Stage 02 — Reconnaissance & Application Discovery
    # ------------------------------------------------------------------ #
    def stage02_reconnaissance(self) -> HTTPClient:
        """
        Endpoint discovery. Primary source is the external hellhound-spider
        package (pip: hellhound-spider, CLI: `spider` --
        https://github.com/projecthellhound/Hellhound-Spider), via
        modules/reconnaissance/hellhound_adapter.py. It replaced the old
        in-tree StaticCrawler, which only ever extracted server-rendered
        <form> elements and found nothing against a JS-rendered SPA/API-
        backed app. hellhound-spider is declared as a normal dependency
        (requirements.txt / pyproject.toml) so it's installed and upgraded
        through the environment's own package manager, not vendored as a
        file inside this tool.

        CrossForge's own SPA/JS-bundle/OpenAPI modules still run afterward
        as a supplementary merge pass (deduped by Endpoint.key), not as the
        primary source -- cheap insurance if hellhound-spider is
        unavailable, mis-sandboxed (e.g. --no-playwright environments), or
        its noise filter drops something these catch.
        """
        self.console.stage_header(2)
        self._emit("02", "orchestrator", "RECONNAISSANCE_STARTED")
        budget = AdaptiveBudgetManager(self.cfg)
        client = HTTPClient(self.cfg, budget)

        if self.cfg.endpoints_file:
            eps = ExternalEndpointLoader(self.cfg).load()
            ok(f"External loader: {len(eps)} endpoint(s)")
        else:
            try:
                eps = HellhoundSpiderAdapter(self.cfg).discover(self.cfg.target)
                ok(f"hellhound-spider: {len(eps)} endpoint(s)")
            except HellhoundSpiderUnavailable as exc:
                err(str(exc))
                eps = []

        # Fetch the root page once, just for the supplementary SPA/JS-mining
        # modules below -- they work off a page body, not off hellhound's
        # endpoint list.
        html = ""
        try:
            root_resp = client.get(self.cfg.target)
            if root_resp is not None and "text/html" in root_resp.headers.get("Content-Type", ""):
                html = root_resp.text or ""
        except Exception:
            pass

        # SPA/API discovery fallback: triggers on an explicit SPA marker
        # (no server-rendered forms at all) OR on a suspiciously thin
        # result overall, since a real app rarely exposes fewer than a
        # few state-changing endpoints once you're past the landing page.
        spa_detected = SPADiscoveryEngine.is_spa(html) if html else False
        state_changing_eps = [e for e in eps if e.method.upper() in ("POST", "PUT", "PATCH", "DELETE")]
        if spa_detected or len(state_changing_eps) < 3:
            if spa_detected:
                warn("[SPA] SPA detected (no server-side forms) — activating JS/API discovery")
            else:
                warn("[SPA] Very few state-changing endpoints — activating SPA/API discovery fallback")
            spa_eps = SPADiscoveryEngine(client, self.cfg).discover(html or "", self.cfg.target)
            existing_keys = {e.key for e in eps}
            for ep in spa_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)

        if self.cfg.js_mine and html:
            js_eps = JSMiningIntegrator(client, self.cfg).mine_from_page(html, self.cfg.target)
            existing_keys = {e.key for e in eps}
            for ep in js_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)

        oa_eps = OpenAPISpecParser(client, self.cfg).discover_and_load()
        if oa_eps:
            existing_keys = {e.key for e in eps}
            for ep in oa_eps:
                if ep.key not in existing_keys:
                    eps.append(ep)
                    existing_keys.add(ep.key)
            info(f"[OpenAPI] Merged {len(oa_eps)} spec endpoint(s) into scan scope")

        eps = EndpointNormalizer.normalize(eps)
        eps = EndpointNormalizer.label_workflows(eps)
        eps = EndpointNormalizer.rank(eps)

        # For SPAs/REST APIs, a GET can still be state-changing (CSRF-
        # relevant) -- keep those too, not just POST/PUT/PATCH/DELETE.
        if not self.cfg.force_scan:
            scannable = []
            for ep in eps:
                if ep.method.upper() in ("POST", "PUT", "PATCH", "DELETE") or ep.is_auth_ep or ep.is_login_ep or ep.csrf_risk >= 20:
                    scannable.append(ep)
                elif ep.method.upper() == "GET" and is_state_changing_get(ep):
                    scannable.append(ep)
        else:
            scannable = eps

        in_scope = []
        for ep in scannable:
            if self.scope.is_in_scope(ep.url, ep.method):
                in_scope.append(ep)
            else:
                warn(f"dropping out-of-scope endpoint: {ep.method} {ep.url}")
        self.endpoints = in_scope
        self._emit("02", "orchestrator", "ENDPOINT_DISCOVERED", count=len(self.endpoints),
                    spa_mode=spa_detected, total_found=len(eps))
        ok(f"Discovered {len(self.endpoints)} in-scope endpoint(s)"
           + (" [SPA mode]" if spa_detected else ""))
        return client

    # ------------------------------------------------------------------ #
    # Stage 03 — Victim Engine: Authentication & Session Establishment
    # ------------------------------------------------------------------ #
    def stage03_victim_authentication(self) -> None:
        self.console.stage_header(3)
        if not (self.cfg.victim_username and self.cfg.victim_password):
            info("No victim credentials supplied — continuing unauthenticated")
            return

        self._victim_ctx = VictimContext(self.cfg)
        authed = self._victim_ctx.authenticate()
        if not authed:
            err("Victim Engine: authentication failed")
            self._emit("03", "victim", "AUTHENTICATION_ESTABLISHED", status="error")
            return
        self._emit("03", "victim", "AUTHENTICATION_ESTABLISHED", status="ok")
        ok("Victim Engine: authenticated session established")

        if self.cfg.browser_validation:
            self._browser = VictimBrowserEngine(headless=self.cfg.browser_headless)
            self._browser.launch()
            if self.cfg.victim_login_mode == "http":
                self._browser.seed_from_http_session(self._victim_ctx.session, self.cfg.target)
            else:
                self._browser.login_via_browser(
                    login_url=self.cfg.auth_url or self.cfg.target,
                    username=self.cfg.victim_username,
                    password=self.cfg.victim_password,
                )
            metas = [m.to_dict() for m in self._browser.get_cookie_metadata()]
            self._emit("03", "victim", "SESSION_METADATA_CAPTURED", cookies=metas)

    # ------------------------------------------------------------------ #
    # Stage 04 — Endpoint Analysis & CSRF Attack-Surface Mapping
    # ------------------------------------------------------------------ #
    def stage04_detection(self, client: HTTPClient) -> None:
        self.console.stage_header(4)
        collector = CSRFBaselineCollector(client, self.cfg)
        profiler = CSRFTargetProfiler(client, self.cfg)
        pipeline = CSRFDetectionPipeline(self.cfg)
        enforcement_validator = TokenEnforcementValidator(client, self.cfg)

        for ep in self.endpoints:
            baseline = collector.collect(ep)
            if baseline is None:
                continue
            try:
                resp = client.get(ep.url) if ep.method.upper() == "GET" else client.post(ep.url, data=dict(ep.default_data))
            except Exception as e:
                warn(f"request failed for {ep.url}: {e}")
                continue
            if resp is None:
                continue

            profile = profiler.profile(ep, baseline)
            result = pipeline.run_v2(resp, baseline, technique="passive", framework=getattr(profile, "framework", "generic"))
            self._emit("04", "analysis", "CSRF_CONTROL_ANALYZED", endpoint=ep.url, score=result.score, fired=result.fired)
            if result.fired:
                self.detection_results[ep.key] = (ep, baseline, profile, result)

                # Independent, direct proof of server-side enforcement (or its
                # absence): does the server actually reject a tampered/empty
                # token, a mismatched Origin, and does SameSite back it up --
                # as distinct evidence from Stage 06's browser-mediated
                # confirmation. Uses the already-established HTTPClient, not
                # a forged victim session; runs passively (no extra network
                # requests) when cfg.passive_validation_mode is set.
                try:
                    enforcement = enforcement_validator.validate(ep, baseline)
                    self.enforcement_results.append(enforcement)
                    self._emit("04", "analysis", "SERVER_ENFORCEMENT_PROBED", endpoint=ep.url,
                               token_enforced=enforcement.token_enforced,
                               origin_enforced=enforcement.origin_enforced,
                               samesite_enforced=enforcement.samesite_enforced)
                except Exception as e:
                    warn(f"server enforcement probe failed for {ep.url}: {e}")

        ok(f"{len(self.detection_results)} candidate endpoint(s) flagged for validation")

    # ------------------------------------------------------------------ #
    # Stage 05/06 — Attacker Engine simulation + Controlled Validation
    # ------------------------------------------------------------------ #
    def stage05_06_validate(self) -> None:
        self.console.stage_header_combined(5, 6)

        candidates = sorted(self.detection_results.items(), key=lambda kv: -kv[1][3].score)

        if not (self.cfg.browser_validation and self._victim_ctx and self._browser):
            info("Browser-mediated confirmation disabled or victim session unavailable — "
                 "all candidates will be reported as POTENTIAL, not CONFIRMED/PROTECTED")
            return

        if not candidates:
            return

        if not self._confirm_active_validation(len(candidates[:max(0, self.cfg.max_browser_confirmations)])):
            warn("Stage 05/06 active validation declined/skipped — "
                 "all candidates will be reported as POTENTIAL, not CONFIRMED/PROTECTED")
            return

        self._attacker = AttackerOriginServer(
            bind_host=self.cfg.attacker_bind_host, bind_port=self.cfg.attacker_bind_port,
        )
        self._attacker.start()
        self._emit("05", "attacker", "ATTACKER_ORIGIN_INITIALIZED", origin=f"{self.cfg.attacker_bind_host}:{self._attacker.bind_port}")

        memory = CSRFLearningMemory()
        validator = CrossOriginValidator(
            victim_ctx=self._victim_ctx, browser=self._browser, attacker=self._attacker,
            state_check_path=self.cfg.target,
            screenshot_dir=os.path.join(self.cfg.output_dir, "screenshots") if self._maybe_mkdir_screens() else None,
        )

        budget = max(0, self.cfg.max_browser_confirmations)
        for key, (ep, baseline, profile, result) in candidates[:budget]:
            try:
                techs = CSRFTechniqueEngine.build_for_endpoint(ep, profile, memory, self.cfg)
            except Exception as e:
                warn(f"technique selection failed for {ep.url}: {e}")
                continue
            if not techs:
                continue
            technique = techs[0]
            payload = dict(ep.default_data) or {p: f"crossforge_{uuid.uuid4().hex[:6]}" for p in ep.params}
            self._emit("05", "attacker", "CROSS_ORIGIN_TEST_STARTED", endpoint=ep.url, technique=technique.name)
            try:
                bresult = validator.validate(ep, technique, payload)
            except Exception as e:
                warn(f"browser validation errored for {ep.url}: {e}")
                continue
            self.browser_results[key] = bresult
            self._emit("06", "analysis", "FINDING_CLASSIFIED", endpoint=ep.url, verdict=bresult.verdict.value)
            if bresult.verdict == BrowserValidationVerdict.CONFIRMED:
                memory.mark_success(ep.url, technique.name)
            else:
                memory.mark_failure(ep.url, technique.name)

        self._attacker.stop()

    def _confirm_active_validation(self, n_candidates: int) -> bool:
        """
        Spec section 8 / "Security & Execution Requirements": human approval
        gates before active, state-changing validation against the target.
        scope.yaml's require_human_approval (default True) is the gate;
        `--yes`/`cfg.assume_yes` is the explicit, operator-set override for
        a pre-authorized or non-interactive engagement.

        This stage is the one that actually fires forged cross-origin
        requests at the target using a real, authenticated victim session
        -- it's exactly the action the human-approval requirement exists
        for, and (before this fix) nothing in the live pipeline ever
        checked `require_human_approval` at all, despite ScopeGuard loading
        it from scope.yaml.
        """
        if not self.scope.require_human_approval or self.cfg.assume_yes:
            return True
        if not sys.stdin.isatty():
            warn("require_human_approval is set in scope.yaml but this run is "
                 "non-interactive (no TTY) — refusing to guess; pass --yes to "
                 "confirm active validation for a pre-authorized/scheduled run.")
            return False
        warn(f"About to actively validate {n_candidates} candidate(s) against "
             f"{self.cfg.target} — this sends real forged cross-origin requests "
             f"through a live, authenticated victim session (Stage 05/06).")
        try:
            answer = input("Type 'yes' to proceed, anything else to skip active "
                            "validation (report as POTENTIAL instead): ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return answer == "yes"

    def _maybe_mkdir_screens(self) -> bool:
        try:
            os.makedirs(os.path.join(self.cfg.output_dir, "screenshots"), exist_ok=True)
            return True
        except Exception:
            return False

    # ------------------------------------------------------------------ #
    # Stage 07 — Evidence Correlation & Professional Reporting
    # ------------------------------------------------------------------ #
    def stage07_reporting(self) -> str:
        self.console.stage_header(7)

        grade_map = {
            BrowserValidationVerdict.CONFIRMED: VerificationGrade.CONFIRMED,
            BrowserValidationVerdict.PROTECTED: VerificationGrade.REJECTED,
            BrowserValidationVerdict.INCONCLUSIVE: VerificationGrade.CANDIDATE,
        }

        for idx, (key, (ep, baseline, profile, result)) in enumerate(self.detection_results.items(), start=1):
            bresult = self.browser_results.get(key)
            if bresult is not None:
                grade = grade_map[bresult.verdict]
                technique = bresult.technique
                evidence = {
                    "baseline_hash": bresult.baseline_hash, "post_attack_hash": bresult.post_attack_hash,
                    "poc_url": bresult.poc_url, "reason": bresult.reason,
                }
            else:
                # Never reached Stage 06 (browser validation off or budget-capped):
                # spec's POTENTIAL class -- controls look weak, exploitability unproven.
                grade = VerificationGrade.PROBABLE
                technique = "passive"
                evidence = {"note": "not confirmed via browser-mediated validation (budget-capped or disabled)"}

            self.findings.append(HandoffFinding(
                finding_id=uuid.uuid4().hex[:12],
                scan_id=self.assessment_id,
                timestamp=datetime.now(timezone.utc).isoformat(),
                endpoint_url=ep.url,
                http_method=ep.method,
                parameter_name=",".join(ep.params) if ep.params else "",
                finding_type=result.finding_type.value if hasattr(result.finding_type, "value") else str(result.finding_type),
                technique=technique,
                severity=result.severity.value if hasattr(result.severity, "value") else str(result.severity),
                verification_grade=grade.value,
                reproduction_confidence=int(result.score),
                description=result.evidence,
                evidence=evidence,
            ))

        confirmed = [f for f in self.findings if f.verification_grade == VerificationGrade.CONFIRMED.value]
        potential = [f for f in self.findings if f.verification_grade == VerificationGrade.PROBABLE.value]
        protected = [f for f in self.findings if f.verification_grade == VerificationGrade.REJECTED.value]
        # (Results summary now printed by the findings/telemetry panels below,
        # at the end of this method, once the report has actually been built.)

        # Cross-endpoint correlation (spec Phase 5 / stage 07): login-CSRF +
        # admin-action-CSRF chains, site-wide missing-token patterns, and
        # systemic weak-token-validation patterns across the findings this
        # run produced. NOTE: this is unrelated to the legacy "exploit
        # chains" (DualRoleEngine.ExploitChain / `chains=[]` below) -- those
        # belong to the server-side cookie-forging trust model this agent
        # deliberately does not run (see MIGRATION_NOTES.md); `chains` stays
        # empty on purpose, not as an open gap.
        correlator = CrossEndpointCorrelator()
        for f in self.findings:
            correlator.register(f)
        correlations = correlator.correlate()
        if correlations:
            self._emit("07", "analysis", "CROSS_ENDPOINT_CORRELATIONS_FOUND", count=len(correlations),
                       types=[c["type"] for c in correlations])

        report_builder = ClientReportBuilder(self.cfg)
        report_path = report_builder.build(
            findings=self.findings, correlations=correlations, chains=[],
            enforcement=self.enforcement_results,
            cp_summary={"candidates": len(self.detection_results)},
            scan_meta={"target": self.cfg.target, "scan_id": self.assessment_id,
                       "started_at": self.started_at.isoformat()},
        )

        handoff = ScanHandoff(
            scan_id=self.assessment_id, target=self.cfg.target,
            timestamp_start=self.started_at.isoformat(),
            timestamp_end=datetime.now(timezone.utc).isoformat(),
        ) if _scan_handoff_supports_kwargs() else None

        if handoff is not None:
            serializer = HandoffSerializer(self.cfg)
            handoff_path = serializer.emit(handoff, self.findings, [], {"candidates": len(self.detection_results)}, self.started_at)
            ok(f"Handoff JSON written to {handoff_path}")

        ok(f"Report written to {report_path}")
        self._emit("07", "reporting", "REPORT_GENERATED", path=report_path)

        inconclusive_n = len(self.findings) - len(confirmed) - len(potential) - len(protected)
        self.console.findings_panel(self.findings)
        evidence_posture = ("LIVE BROWSER-VALIDATED (Stage 05/06 ran)" if self.browser_results
                             else "PASSIVE / HTTP-LEVEL ONLY (Stage 05/06 skipped or declined)")
        self.console.telemetry(
            summary={"confirmed": len(confirmed), "potential": len(potential),
                     "protected": len(protected), "inconclusive": inconclusive_n},
            durations=self._durations,
            assessment_id=self.assessment_id, target=self.cfg.target,
            scan_meta={"evidence_posture": evidence_posture},
        )
        return report_path

    # ------------------------------------------------------------------ #
    def run(self) -> str:
        self.console.hero(self.cfg.target, self.assessment_id, self.started_at)
        self.console.pipeline_overview()

        t0 = time.perf_counter()
        self.stage01_scope_validation()
        self._durations[1] = time.perf_counter() - t0
        self.console.stage_footer(1, self._durations[1], "Scope validated")

        t0 = time.perf_counter()
        client = self.stage02_reconnaissance()
        self._durations[2] = time.perf_counter() - t0
        self.console.stage_footer(2, self._durations[2], f"{len(self.endpoints)} in-scope endpoint(s)")

        t0 = time.perf_counter()
        self.stage03_victim_authentication()
        self._durations[3] = time.perf_counter() - t0
        self.console.stage_footer(
            3, self._durations[3],
            "Authenticated session established" if self._victim_ctx
            else "Unauthenticated (no victim credentials supplied)")

        t0 = time.perf_counter()
        self.stage04_detection(client)
        self._durations[4] = time.perf_counter() - t0
        self.console.stage_footer(4, self._durations[4], f"{len(self.detection_results)} candidate(s) flagged")

        t0 = time.perf_counter()
        self.stage05_06_validate()
        combined = time.perf_counter() - t0
        # Stages 5 and 6 share one orchestrator method/one human-approval
        # gate (spec: attack simulation + its own validation pass happen in
        # the same browser-mediated step) -- timed together, reported as
        # each stage's own footer since the pipeline strip still shows them
        # as two stages.
        self._durations[5] = combined
        self._durations[6] = 0.0
        if self.browser_results:
            confirmed_n = sum(1 for r in self.browser_results.values()
                               if r.verdict == BrowserValidationVerdict.CONFIRMED)
            protected_n = sum(1 for r in self.browser_results.values()
                               if r.verdict == BrowserValidationVerdict.PROTECTED)
            inconclusive_n = sum(1 for r in self.browser_results.values()
                                  if r.verdict == BrowserValidationVerdict.INCONCLUSIVE)
            result_line = f"{confirmed_n} CONFIRMED, {protected_n} PROTECTED, {inconclusive_n} INCONCLUSIVE"
        else:
            result_line = "Active validation skipped/declined — candidates reported as POTENTIAL"
        # One combined box above (stage_header_combined) gets one OUTPUT
        # line, not two -- printing stage_footer(6, ...) as well would
        # reproduce the exact "two footers for one box" bug this was
        # meant to fix.
        self.console.stage_footer(5, combined, result_line)

        try:
            t0 = time.perf_counter()
            path = self.stage07_reporting()
            self._durations[7] = time.perf_counter() - t0
            return path
        finally:
            self._teardown()

    def _teardown(self) -> None:
        if self._browser:
            self._browser.close()
        if self._attacker and self._attacker._httpd:
            self._attacker.stop()


def _scan_handoff_supports_kwargs() -> bool:
    try:
        import inspect
        sig = inspect.signature(ScanHandoff.__init__)
        return all(p in sig.parameters for p in ("scan_id", "target"))
    except Exception:
        return False
