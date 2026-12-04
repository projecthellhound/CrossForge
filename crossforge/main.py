"""
crossforge/main.py

CLI entry point. After `pip install -e .`, this is exposed as the
`crossforge` console script (see pyproject.toml), so the agent runs as:

    crossforge --target https://staging.example.com/

main.py's only job is argument parsing and handing off to
CrossForgeOrchestrator; all real logic lives in core/orchestrator.py and
the engines/modules packages.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys

from crossforge.core.config import ScopeViolation
from crossforge.core.logging_utils import TOOL_NAME, VERSION, err, info, ok, set_verbose
from crossforge.core.orchestrator import CrossForgeOrchestrator


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="crossforge",
        description="CrossForge — semi-autonomous CSRF vulnerability assessment agent",
    )
    p.add_argument("--target", help="Target URL or domain (e.g. https://app.example.com/)")
    p.add_argument("--update-spider", action="store_true",
                    help="Upgrade the hellhound-spider dependency (pip install -U hellhound-spider) and exit")

    recon = p.add_argument_group("Stage 02 — reconnaissance (hellhound-spider)")
    recon.add_argument("--spider-binary", dest="spider_binary", default=None,
                        help="Path to the `spider` executable, if not on PATH (default: 'spider')")
    recon.add_argument("--spider-no-playwright", dest="spider_no_playwright", action="store_true", default=None,
                        help="Disable hellhound-spider's headless-browser SPA scanning (passes --no-playwright through)")
    recon.add_argument("--spider-max-runtime", dest="spider_max_runtime", type=int, default=None,
                        help="Wall-clock cap in seconds for the hellhound-spider crawl (default: derived from --rps/timeout)")
    recon.add_argument("--spider-arg", dest="spider_extra_args", action="append", default=None,
                        help="Extra raw argument to pass through to `spider`, repeatable "
                             "(e.g. --spider-arg --subdomains --spider-arg --extract)")

    auth = p.add_argument_group("Victim Engine (Stage 03)")
    auth.add_argument("--auth-url", help="Login endpoint, if different from --target")
    auth.add_argument("--username", dest="victim_username", help="Test account username/email")
    auth.add_argument("--password", dest="victim_password", help="Test account password")
    auth.add_argument("--mfa-secret", dest="victim_mfa_secret", help="Base32 TOTP secret for MFA, if required")
    auth.add_argument("--login-mode", dest="victim_login_mode", choices=["http", "browser"], default=None,
                       help="How the Victim Engine establishes its session (default: config/settings.yaml)")

    valid = p.add_argument_group("Stage 05/06 — browser-mediated validation")
    valid.add_argument("--no-browser-validation", dest="browser_validation", action="store_const", const=False,
                        default=None, help="Skip Playwright-based confirmation; report Stage 4 candidates as POTENTIAL only")
    valid.add_argument("--headed", dest="browser_headless", action="store_const", const=False,
                        default=None, help="Run the victim browser headed (visible), for debugging")
    valid.add_argument("--max-confirmations", dest="max_browser_confirmations", type=int, default=None,
                        help="Cap on how many Stage 4 candidates get the (slow) browser-mediated confirmation pass")
    valid.add_argument("--yes", "-y", dest="assume_yes", action="store_true", default=None,
                        help="Skip the interactive Stage 05/06 human-approval prompt (scope.yaml: require_human_approval) "
                             "-- use only for a pre-authorized or non-interactive/scheduled engagement")

    run = p.add_argument_group("Run behavior")
    run.add_argument("--output-dir", dest="output_dir", default=None, help="Where reports/evidence are written")
    run.add_argument("--crawl-limit", dest="crawl_limit", type=int, default=None)
    run.add_argument("--request-budget", dest="request_budget", type=int, default=None)
    run.add_argument("--rps", dest="rps", type=float, default=None, help="Max requests/second")
    run.add_argument("--cred-file", dest="cred_file", default=None, help="JSON file with victim credentials (overrides --username/--password)")
    run.add_argument("-v", "--verbose", action="store_true")
    run.add_argument("-q", "--quiet", action="store_true")
    run.add_argument("--version", action="store_true", help="Print version and exit")
    return p


def cli_main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"{TOOL_NAME} v{VERSION}")
        return 0

    if args.update_spider:
        binary = shutil.which("spider")
        if not binary:
            err("hellhound-spider isn't installed (no `spider` on PATH) -- "
                "run `pip install hellhound-spider` first")
            return 1
        info("Upgrading hellhound-spider (pip install -U hellhound-spider)...")
        result = subprocess.run([sys.executable, "-m", "pip", "install", "-U",
                                  "--break-system-packages", "hellhound-spider"])
        if result.returncode != 0:
            # --break-system-packages isn't recognized on every pip/Python
            # build (e.g. inside an already-activated venv) -- retry without it.
            result = subprocess.run([sys.executable, "-m", "pip", "install", "-U", "hellhound-spider"])
        if result.returncode == 0:
            ok("hellhound-spider upgraded.")
            return 0
        err("hellhound-spider upgrade failed -- see pip output above.")
        return 1

    if not args.target:
        parser.error("the following arguments are required: --target")

    set_verbose(args.verbose, args.quiet)
    # No separate ASCII banner here -- CrossForgeOrchestrator.run() opens
    # with ConsoleUI.hero(), a richer boxed header carrying the real target
    # and assessment ID, which this would only have duplicated.

    overrides = {k: v for k, v in vars(args).items()
                 if k not in ("target", "version", "verbose", "quiet", "update_spider") and v is not None}

    try:
        orchestrator = CrossForgeOrchestrator(args.target, overrides)
        orchestrator.run()
        return 0
    except ScopeViolation as e:
        err(f"Refusing to proceed — scope violation: {e}")
        return 2
    except KeyboardInterrupt:
        err("Interrupted by operator.")
        return 130
    except Exception as e:
        err(f"Assessment aborted: {e}")
        if args.verbose:
            raise
        return 1


def run() -> None:
    """setuptools console_scripts target."""
    sys.exit(cli_main())


if __name__ == "__main__":
    run()
