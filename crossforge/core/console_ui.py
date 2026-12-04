"""
crossforge/core/console_ui.py

Enterprise-style CLI presentation layer for CrossForge's seven-stage
pipeline. Structured after a provided CLI template (hero banner, pipeline
overview strip, boxed per-stage headers with objective/focus/control-gate
lines, a findings register panel, and a telemetry closeout panel) --
adapted to CrossForge's *real* stages and *real* findings.

Important difference from that template: the template was an explicit
presentation simulator -- synthetic findings, no network I/O, a fixed
animated progress bar standing in for work that never happened. CrossForge
does real, variable-duration work (live HTTP/browser traffic against an
authorized target), so this module:
  - never fabricates findings, counts, or timings -- every value it prints
    is read from the orchestrator's actual state after the stage runs;
  - has no animated progress bar. A bar that fills to 100% on a fixed
    schedule means something for a simulator; for a real scan it would
    either lie about progress or (worse) tempt something back toward
    time.sleep()-based waiting next to live Playwright event dispatch,
    which is exactly the Stage 06 timing bug this tool already hit once.
    Real elapsed time, printed after the stage actually finishes, is both
    simpler and honest;
  - keeps the existing ok()/warn()/err()/info() line-by-line logging
    (logging_utils.py) untouched *inside* stage bodies -- this module only
    owns the hero banner, the pipeline strip, the box drawn immediately
    before/after each stage, and the two closing panels.
"""
from __future__ import annotations

import os
import shutil
import sys
import textwrap
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from crossforge.core.logging_utils import TOOL_NAME, VERSION


class T:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    WHITE  = "\033[38;5;255m"
    SLATE  = "\033[38;5;245m"
    MUTED  = "\033[38;5;240m"
    CYAN   = "\033[38;5;51m"
    ICE    = "\033[38;5;117m"
    BLUE   = "\033[38;5;75m"
    VIOLET = "\033[38;5;141m"
    MINT   = "\033[38;5;85m"
    LIME   = "\033[38;5;118m"
    AMBER  = "\033[38;5;220m"
    RED    = "\033[38;5;203m"
    LINE   = "\033[38;5;239m"


STAGE_COLORS = [T.CYAN, T.BLUE, T.VIOLET, T.AMBER, T.RED, T.RED, T.MINT]

# Real CrossForge stages (spec sections referenced in MIGRATION_NOTES.md),
# not the generic pentest-console placeholder text. Stage 5 and 6 are
# driven by the same orchestrator method (stage05_06_validate) and fire
# back to back, same as the phase_header(5)/phase_header(6) pair that
# preceded this module.
STAGES: List[Dict[str, Any]] = [
    {
        "name": "TARGET INITIALIZATION & SCOPE VALIDATION", "short": "SCOPE",
        "focus": "Target normalization and authorization-boundary enforcement",
        "objective": "Refuse to run against anything outside scope.yaml's allowed_origins/-paths.",
        "gate": "SCOPE ENFORCED",
    },
    {
        "name": "RECONNAISSANCE & APPLICATION DISCOVERY", "short": "RECON",
        "focus": "hellhound-spider crawl + SPA/JS-bundle/OpenAPI merge, filtered to scope",
        "objective": "Build the candidate endpoint set the rest of the pipeline will test.",
        "gate": "PASSIVE DISCOVERY",
    },
    {
        "name": "VICTIM ENGINE — AUTHENTICATION & SESSION ESTABLISHMENT", "short": "AUTH",
        "focus": "Establish the authorized test account's session (HTTP or browser-mediated)",
        "objective": "Give later stages a real authenticated session to test from, nothing else.",
        "gate": "TEST ACCOUNT ONLY",
    },
    {
        "name": "ENDPOINT ANALYSIS & CSRF ATTACK-SURFACE MAPPING", "short": "DETECT",
        "focus": "Baseline collection + token/origin-validation detector pipeline",
        "objective": "Flag endpoints whose CSRF defenses look missing or weak, with a confidence score.",
        "gate": "DETECTION ONLY",
    },
    {
        "name": "ATTACKER ENGINE — CROSS-ORIGIN ATTACK SIMULATION", "short": "ATTACK",
        "focus": "Serve a cross-origin forged-request PoC from the isolated Attacker Engine",
        "objective": "Reproduce the suspected CSRF as a real cross-origin request, not a guess.",
        "gate": "HUMAN APPROVAL GATED",
    },
    {
        "name": "CONTROLLED VULNERABILITY VALIDATION & IMPACT ASSESSMENT", "short": "VALIDATE",
        "focus": "Victim browser observes whether the forged request actually changed state",
        "objective": "Classify each candidate as CONFIRMED, PROTECTED, or INCONCLUSIVE from real evidence.",
        "gate": "HUMAN APPROVAL GATED",
    },
    {
        "name": "EVIDENCE CORRELATION & PROFESSIONAL REPORTING", "short": "REPORT",
        "focus": "Cross-endpoint correlation, handoff JSON, and the client-facing report",
        "objective": "Turn this run's evidence into a traceable, confidence-labeled deliverable.",
        "gate": "REPORT READY",
    },
]

_SEV_COLOR = {"CRITICAL": T.RED, "HIGH": T.RED, "MEDIUM": T.AMBER, "LOW": T.ICE, "INFO": T.SLATE}
_STATUS_COLOR = {
    "CONFIRMED": T.RED, "PROBABLE": T.AMBER, "CANDIDATE": T.ICE,
    "REJECTED": T.MINT,  # REJECTED == a defense held (PROTECTED), not a dead end
}
_STATUS_LABEL = {
    "CONFIRMED": "CONFIRMED", "PROBABLE": "POTENTIAL",
    "CANDIDATE": "INCONCLUSIVE", "REJECTED": "PROTECTED",
}


class ConsoleUI:
    def __init__(self, color: Optional[bool] = None, quiet: bool = False):
        self.tty = sys.stdout.isatty()
        self.color = (color if color is not None else self.tty) and os.getenv("NO_COLOR") is None
        self.quiet = quiet
        cols, _ = shutil.get_terminal_size((100, 40))
        self.width = max(84, min(cols - 2, 132))

    # ------------------------------------------------------------------ #
    def paint(self, value: str, *styles: str) -> str:
        return ("".join(styles) + value + T.RESET) if self.color else value

    def _border(self, char: str, style: str = T.LINE) -> None:
        if char == "top":
            line = "╔" + "═" * (self.width - 2) + "╗"
        elif char == "bottom":
            line = "╚" + "═" * (self.width - 2) + "╝"
        elif char == "mid":
            line = "╠" + "═" * (self.width - 2) + "╣"
        else:
            line = char * self.width
        print(self.paint(line, style))

    def _centered(self, value: str, style: str = T.WHITE) -> None:
        pad = max(0, (self.width - len(value)) // 2)
        print(" " * pad + self.paint(value, style))

    def _wrap(self, value: str, indent: str = "     ") -> None:
        width = max(20, self.width - len(indent) - 2)
        for line in textwrap.wrap(str(value), width=width, subsequent_indent=indent,
                                  break_long_words=True, break_on_hyphens=False):
            print(indent + line)

    # ------------------------------------------------------------------ #
    def hero(self, target: str, assessment_id: str, started: datetime) -> None:
        if self.quiet:
            return
        self._border("top", T.CYAN)
        self._centered(f"{TOOL_NAME.upper()}  v{VERSION}", T.BOLD + T.WHITE)
        self._centered("SEMI-AUTONOMOUS CSRF VULNERABILITY ASSESSMENT AGENT", T.BOLD + T.CYAN)
        self._centered("VICTIM/ATTACKER ENGINE SEPARATION  /  SCOPE-ENFORCED  /  HUMAN-APPROVAL GATED", T.SLATE)
        self._border("mid", T.CYAN)
        local_start = started.astimezone().strftime("%Y-%m-%d  %H:%M:%S %Z")
        left = f"ASSESSMENT  {assessment_id}"
        right = f"STARTED  {local_start}"
        spaces = max(2, self.width - len(left) - len(right) - 4)
        print("  " + self.paint(left, T.BOLD, T.ICE) + " " * spaces + self.paint(right, T.SLATE))
        print("  " + self.paint("TARGET", T.BOLD, T.SLATE) + "      " + self.paint(target, T.WHITE))
        print("  " + self.paint("EXECUTION", T.BOLD, T.SLATE) + "  " + self.paint("LIVE ASSESSMENT", T.AMBER, T.BOLD)
              + self.paint("   ·   REAL NETWORK I/O AGAINST AN AUTHORIZED TARGET ONLY", T.SLATE))
        self._border("bottom", T.CYAN)
        print()

    def pipeline_overview(self) -> None:
        if self.quiet:
            return
        print("  " + self.paint("ASSESSMENT PIPELINE", T.BOLD, T.WHITE)
              + "  " + self.paint("07 STAGES  /  ORDERED EXECUTION TRACE", T.SLATE))
        self._border("─")
        names = [f"{i:02d} {s['short']}" for i, s in enumerate(STAGES, 1)]
        print("  " + self.paint("   ›   ".join(names), T.BOLD, T.ICE))
        self._border("─")

    def stage_header(self, index: int, note: Optional[str] = None) -> None:
        if self.quiet:
            return
        stage = STAGES[index - 1]
        accent = STAGE_COLORS[index - 1]
        title = f"STAGE {index:02d}  /  {stage['name']}"
        print()
        self._border("─", accent)
        print("  " + self.paint(title, T.BOLD, accent))
        print("  " + self.paint("OBJECTIVE", T.SLATE, T.BOLD) + "  " + stage["objective"])
        print("  " + self.paint("FOCUS", T.SLATE, T.BOLD) + "      " + stage["focus"])
        print("  " + self.paint("CONTROL", T.SLATE, T.BOLD) + "    " + self.paint(stage["gate"], T.AMBER)
              + (("   " + self.paint(note, T.SLATE)) if note else ""))
        self._border("─", accent)

    def stage_header_combined(self, index_a: int, index_b: int) -> None:
        """Stages 5 and 6 run inside one orchestrator method and share one
        human-approval gate (one browser-mediated pass does both the
        cross-origin attack simulation and the validation read-back) --
        drawn as a single box instead of two headers with no footer
        between them, which was the actual bug this replaced: two boxes
        printed back to back, then both footers together at the very end."""
        if self.quiet:
            return
        a, b = STAGES[index_a - 1], STAGES[index_b - 1]
        accent = STAGE_COLORS[index_a - 1]
        title = f"STAGE {index_a:02d}/{index_b:02d}  /  {a['short']} → {b['short']}"
        print()
        self._border("─", accent)
        print("  " + self.paint(title, T.BOLD, accent))
        print("  " + self.paint("OBJECTIVE", T.SLATE, T.BOLD) + "  " + a["objective"])
        print("  " + self.paint("", T.SLATE, T.BOLD) + "            " + b["objective"])
        print("  " + self.paint("FOCUS", T.SLATE, T.BOLD) + "      " + a["focus"])
        print("  " + self.paint("", T.SLATE, T.BOLD) + "            " + b["focus"])
        print("  " + self.paint("CONTROL", T.SLATE, T.BOLD) + "    " + self.paint(a["gate"], T.AMBER))
        self._border("─", accent)

    def stage_footer(self, index: int, duration_s: float, result_line: str) -> None:
        if self.quiet:
            return
        accent = STAGE_COLORS[index - 1]
        print("  " + self.paint("OUTPUT", T.SLATE, T.BOLD) + "   " + result_line
              + "  " + self.paint(f"({duration_s:.2f}s)", T.MUTED))

    # ------------------------------------------------------------------ #
    def findings_panel(self, findings: Sequence[Any]) -> None:
        if self.quiet:
            return
        print()
        self._border("═", T.VIOLET)
        print("  " + self.paint("FINDINGS REGISTER", T.BOLD, T.WHITE)
              + "  " + self.paint(f"{len(findings)} RECORD(S) — REAL EVIDENCE FROM THIS RUN", T.SLATE))
        self._border("─", T.VIOLET)
        if not findings:
            print("  " + self.paint("No candidate endpoints met the threshold for a finding this run.", T.SLATE))
        for f in findings:
            sev = getattr(f, "severity", "INFO")
            grade = getattr(f, "verification_grade", "CANDIDATE")
            status = _STATUS_LABEL.get(grade, grade)
            sev_col = _SEV_COLOR.get(sev, T.ICE)
            status_col = _STATUS_COLOR.get(grade, T.AMBER)
            print("  " + self.paint(getattr(f, "finding_id", "")[:12], T.CYAN, T.BOLD)
                  + "  " + self.paint(sev, T.BOLD, sev_col)
                  + "  " + self.paint(status, T.BOLD, status_col)
                  + "  " + self.paint(f"{getattr(f, 'http_method', '')} {getattr(f, 'endpoint_url', '')}", T.WHITE))
            print("     " + self.paint("TYPE", T.SLATE, T.BOLD) + f"  {getattr(f, 'finding_type', '')}"
                  + "     " + self.paint("CONFIDENCE", T.SLATE, T.BOLD) + f"  {getattr(f, 'reproduction_confidence', 0)}%"
                  + "     " + self.paint("TECHNIQUE", T.SLATE, T.BOLD) + f"  {getattr(f, 'technique', '')}")
            if getattr(f, "description", ""):
                self._wrap(str(f.description), indent="     ")
            remediation = getattr(f, "remediation", "")
            if remediation:
                self._wrap("Remediation: " + remediation, indent="     ")
            print()
        self._border("═", T.VIOLET)

    def telemetry(self, summary: Dict[str, int], durations: Dict[int, float],
                  assessment_id: str, target: str, scan_meta: Optional[Dict[str, Any]] = None) -> None:
        if self.quiet:
            return
        total = sum(durations.values())
        print()
        self._border("top", T.CYAN)
        self._centered("ASSESSMENT TELEMETRY  /  EXECUTION CLOSEOUT", T.BOLD + T.WHITE)
        self._border("mid", T.CYAN)
        cells = [
            ("STAGES", f"{len(durations):02d} / 07", T.CYAN),
            ("CONFIRMED", f"{summary.get('confirmed', 0):02d}", T.RED),
            ("POTENTIAL", f"{summary.get('potential', 0):02d}", T.AMBER),
            ("PROTECTED", f"{summary.get('protected', 0):02d}", T.MINT),
            ("INCONCLUSIVE", f"{summary.get('inconclusive', 0):02d}", T.ICE),
        ]
        segment = max(14, (self.width - 8) // len(cells))
        for label, _, _ in cells:
            print("  " + self.paint(label.center(segment), T.SLATE, T.BOLD), end="")
        print()
        for _, value, clr in cells:
            print("  " + self.paint(value.center(segment), T.BOLD, clr), end="")
        print()
        self._border("─")
        print("  " + self.paint("TOTAL RUNTIME", T.SLATE, T.BOLD) + "  " + self.paint(f"{total:.2f}s", T.WHITE, T.BOLD))
        print("  " + self.paint("ASSESSMENT ID", T.SLATE, T.BOLD) + "   " + assessment_id)
        print("  " + self.paint("TARGET", T.SLATE, T.BOLD) + "          " + target)
        evidence_posture = (scan_meta or {}).get("evidence_posture", "PASSIVE / HTTP-LEVEL ONLY")
        print("  " + self.paint("EVIDENCE POSTURE", T.SLATE, T.BOLD) + " " + self.paint(evidence_posture, T.AMBER, T.BOLD))
        self._border("bottom", T.CYAN)
        print()
        self._border("─")
        print("  " + self.paint("OPERATIONAL NOTE", T.BOLD, T.WHITE))
        self._wrap(
            "This was a live assessment against the target named above, bounded by scope.yaml's "
            "allowed_origins/-paths. Stage 05/06 cross-origin validation ran only after the "
            "scope.yaml require_human_approval gate was satisfied (explicit operator confirmation, "
            "or --yes for a pre-authorized engagement). Findings above reflect real responses "
            "observed during this run, not synthetic or illustrative data.",
            indent="  ",
        )
        self._border("─")
