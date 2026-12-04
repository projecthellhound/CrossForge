#!/usr/bin/env python3
"""
One-shot AST-based decomposition of the CrossForge.py monolith into the new
modular package tree. Run once from /home/claude/CrossForge.
"""
import ast
import os
import sys
import textwrap

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, "_source_CrossForge.py")
PKG = os.path.join(ROOT, "crossforge")

with open(SRC, "r", encoding="utf-8") as f:
    src_lines = f.readlines()
src_text = "".join(src_lines)

tree = ast.parse(src_text, filename=SRC)

# ---- locate the shared header (imports / module constants before first class/def) ----
first_body_lineno = None
for node in tree.body:
    if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        first_body_lineno = node.lineno
        break
HEADER = "".join(src_lines[:first_body_lineno - 1])

# ---- mapping: name -> target file (relative to crossforge/ package) ----
# "LEGACY" routes to a single reference-only file excluded from the live pipeline.
MAP = {
    # core/logging_utils.py
    "C": "core/logging_utils.py",
    "StatusBoard": "core/logging_utils.py",
    "color": "core/logging_utils.py",
    "tprint": "core/logging_utils.py",
    "vprint": "core/logging_utils.py",
    "ok": "core/logging_utils.py",
    "warn": "core/logging_utils.py",
    "err": "core/logging_utils.py",
    "info": "core/logging_utils.py",
    "found": "core/logging_utils.py",
    "phase_header": "core/logging_utils.py",
    "phase_summary_box": "core/logging_utils.py",
    "section": "core/logging_utils.py",
    "print_finding_card": "core/logging_utils.py",

    # core/models.py  (enums + dataclasses shared across the whole package)
    "Severity": "core/models.py",
    "FindingType": "core/models.py",
    "VerificationGrade": "core/models.py",
    "VolatilityClass": "core/models.py",
    "ProtectionModel": "core/models.py",
    "TechniqueTier": "core/models.py",
    "BudgetMode": "core/models.py",
    "ScanConfig": "core/models.py",
    "Endpoint": "core/models.py",
    "TokenAnalysis": "core/models.py",
    "CookieAnalysis": "core/models.py",
    "CSRFBaseline": "core/models.py",
    "Technique": "core/models.py",
    "DetectionSignal": "core/models.py",
    "DetectionResult": "core/models.py",
    "HandoffFinding": "core/models.py",
    "ScanHandoff": "core/models.py",
    "TokenRotationPolicy": "core/models.py",
    "TokenScope": "core/models.py",
    "MinedEndpoint": "core/models.py",
    "FrameworkProfile": "core/models.py",
    "TokenDepthResult": "core/models.py",
    "ForensicVerdict": "core/models.py",
    "AuditEntry": "core/models.py",
    "VictimProfile": "core/models.py",
    "VictimContext": "core/models.py",
    "StateSnapshot": "core/models.py",
    "ExploitEvidence": "core/models.py",
    "VictimBypassResult": "core/models.py",
    "CriticalWorkflow": "core/models.py",
    "VictimCentricFinding": "core/models.py",

    # core/http_client.py
    "AdaptiveBudgetManager": "core/http_client.py",
    "AdaptiveRateController": "core/http_client.py",
    "HTTPClient": "core/http_client.py",
    "TargetLivenessChecker": "core/http_client.py",
    "NetworkJitterCalibrator": "core/http_client.py",
    "AdaptiveBudgetManagerV2": "core/http_client.py",

    # core/utils.py
    "classify_path_heuristics": "core/utils.py",
    "_body_hash": "core/utils.py",
    "_norm_body_hash": "core/utils.py",
    "_tokenize_4gram": "core/utils.py",
    "sim_delta": "core/utils.py",
    "_random_token": "core/utils.py",
    "_matches_any": "core/utils.py",
    "now_iso": "core/utils.py",
    "finding_id": "core/utils.py",

    # core/authorization_guard.py
    "SafetyGuardrails": "core/authorization_guard.py",

    # core/assessment_context.py  (cross-stage adaptive control-plane state)
    "ControlPlaneIntelligence": "core/assessment_context.py",
    "AdaptiveScanController": "core/assessment_context.py",

    # core/event_manager.py
    "ScanSessionLogger": "core/event_manager.py",

    # modules/reconnaissance/*
    "JavaScriptAPIMiner": "modules/reconnaissance/js_miner.py",
    "JSMiningIntegrator": "modules/reconnaissance/js_miner.py",
    "OpenAPISpecParser": "modules/reconnaissance/openapi_parser.py",
    "FrameworkDetector": "modules/reconnaissance/framework_detector.py",
    "FrameworkDetectionEngineV2": "modules/reconnaissance/framework_detector.py",
    "SPADiscoveryEngine": "modules/reconnaissance/spa_discovery.py",
    "StaticCrawler": "modules/reconnaissance/static_crawler.py",
    "CSRFTargetProfiler": "modules/reconnaissance/target_profiler.py",
    "BaselineWorkflowMapper": "modules/reconnaissance/workflow_mapper.py",

    # modules/endpoint_discovery/*
    "ExternalEndpointLoader": "modules/endpoint_discovery/external_loader.py",
    "EndpointNormalizer": "modules/endpoint_discovery/endpoint_normalizer.py",
    "is_state_changing_get": "modules/endpoint_discovery/endpoint_normalizer.py",

    # engines/analysis/*  (deterministic CSRF Analysis Engine, spec section 2D)
    "SemanticStateHasher": "engines/analysis/state_hasher.py",
    "SemanticHasher": "engines/analysis/state_hasher.py",
    "TokenEntropyAnalyzer": "engines/analysis/csrf_token_analyzer.py",
    "TokenRotationAnalyzer": "engines/analysis/csrf_token_analyzer.py",
    "TokenScopeAnalyzer": "engines/analysis/csrf_token_analyzer.py",
    "CSRFTokenManager": "engines/analysis/csrf_token_analyzer.py",
    "CSRFBaselineCollector": "engines/analysis/csrf_token_analyzer.py",
    "_extract_tokens": "engines/analysis/csrf_token_analyzer.py",
    "CSRFProtectionModelDetector": "engines/analysis/origin_validator.py",
    "_analyse_cookies": "engines/analysis/cookie_policy_analyzer.py",
    "_classify_response": "engines/analysis/cookie_policy_analyzer.py",
    "VolatilityClassifier": "engines/analysis/confidence_engine.py",
    "CSRFLearningMemory": "engines/analysis/confidence_engine.py",
    "AdaptiveSignalWeighter": "engines/analysis/confidence_engine.py",
    "FalsePositiveFilter": "engines/analysis/confidence_engine.py",
    "_remediation": "engines/analysis/vulnerability_classifier.py",
    "_cvss": "engines/analysis/vulnerability_classifier.py",
    "_vc_remediation": "engines/analysis/vulnerability_classifier.py",

    # modules/csrf_detection/*
    "CSRFCauseDetector": "modules/csrf_detection/cause_detector.py",
    "CSRFDetectionPipeline": "modules/csrf_detection/detection_pipeline.py",
    "ContentTypeBypassDetector": "modules/csrf_detection/content_type_bypass.py",
    "SameSiteBypassAnalyzer": "modules/csrf_detection/samesite_bypass.py",
    "_enhanced_pipeline_run": "modules/csrf_detection/detection_pipeline.py",

    # engines/attacker/*  (spec section 2C / Stage 05)
    "CSRFTechniqueEngine": "engines/attacker/scenario_generator.py",
    "SameSiteLaxBypassExecutor": "engines/attacker/cross_origin_simulator.py",
    "build_curl_poc": "engines/attacker/scenario_generator.py",
    "_build_for_endpoint_v2": "engines/attacker/scenario_generator.py",

    # modules/validation/*  (spec Stage 06)
    "ThreeStepVerifier": "modules/validation/three_step_verifier.py",
    "ActionConfirmator": "modules/validation/action_confirmator.py",
    "MultiStepWorkflowAnalyzer": "modules/validation/workflow_analyzer.py",
    "CrossEndpointCorrelator": "modules/validation/workflow_analyzer.py",
    "TokenValidationDepthTester": "modules/validation/token_validation_depth.py",
    "ForensicVerdictEngine": "modules/validation/forensic_verdict_engine.py",
    "ForensicStateVerifier": "modules/validation/forensic_verdict_engine.py",
    "TokenEnforcementValidator": "modules/validation/token_enforcement_validator.py",
    "AdaptiveRetester": "modules/validation/adaptive_retester.py",

    # modules/reporting/*  (spec Stage 07)
    "FindingDeduplicator": "modules/reporting/finding_deduplicator.py",
    "HandoffSerializer": "modules/reporting/handoff_serializer.py",
    "EvidenceChain": "modules/reporting/evidence_chain.py",
    "ClientReportBuilder": "modules/reporting/report_builder.py",
    "ExecutiveReportGeneratorV2": "modules/reporting/executive_report.py",

    # engines/victim/*  (spec Stage 03 — only the genuinely reusable pieces)
    "SecureCredentialProvider": "engines/victim/authentication.py",
    "MFAProvider": "engines/victim/authentication.py",
    "TOTPMFAProvider": "engines/victim/authentication.py",
    "ManualMFAProvider": "engines/victim/authentication.py",
    "_build_mfa_provider": "engines/victim/authentication.py",

    # --- LEGACY: embody the server-side cookie-forging "dual-role" model the
    # spec explicitly replaces with real browser-mediated cross-origin testing.
    # Kept only as reference material in third_party/, NOT imported by the
    # new orchestrator or any live stage module.
    "VictimSessionManager": "LEGACY",
    "ThreeSessionOrchestrator": "LEGACY",
    "DualRoleEngine": "LEGACY",
    "VictimBypassEngine": "LEGACY",
    "VictimCentricOrchestrator": "LEGACY",
    "ScanOrchestrator": "LEGACY",
    "BrowserValidationEngine": "LEGACY",
}

LEGACY_FILE = "third_party/legacy_http_forgery_engines.py"

# top-level functions intentionally NOT ported (superseded by new main.py CLI)
SKIP = {"_parse_args", "_parse_kv", "_parse_headers", "main"}

errors = []
buckets = {}  # target_path -> list[(name, start, end)]

for node in tree.body:
    if not isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        continue
    name = node.name
    if name in SKIP:
        continue
    start = node.lineno
    if getattr(node, "decorator_list", None):
        start = min(start, min(d.lineno for d in node.decorator_list))
    end = node.end_lineno
    target = MAP.get(name)
    if target is None:
        errors.append(name)
        continue
    if target == "LEGACY":
        target = LEGACY_FILE
    buckets.setdefault(target, []).append((name, start, end))

if errors:
    print("UNMAPPED NAMES (would be silently dropped):", errors)
    sys.exit(1)

# ---- write each target file ----
for target, items in buckets.items():
    items.sort(key=lambda t: t[1])  # preserve original source order within file
    path = os.path.join(PKG, target)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    chunks = []
    names_in_file = [n for n, _, _ in items]
    chunks.append(f'"""\nAuto-extracted from the CrossForge.py monolith (migration pass).\nContains: {", ".join(names_in_file)}\n"""\n')
    chunks.append(HEADER)
    for name, start, end in items:
        seg = "".join(src_lines[start - 1:end])
        chunks.append("\n\n" + seg.rstrip() + "\n")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(chunks))
    print(f"wrote {target}  ({len(items)} symbols, lines {items[0][1]}-{items[-1][2]} span)")

print("\nDone. %d target files written." % len(buckets))
