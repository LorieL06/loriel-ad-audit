import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .checks import REGISTRY, Context, Thresholds, run_checks
from .errors import InputError
from .loaders import load_paths
from .report import RENDERERS, AuditResult
from .scoring import score
from .severity import Severity
from .timeconv import TimeFormatError, parse_ad_time

SEVERITIES = [s.label for s in Severity]


def _ids(text: str) -> list[str]:
    return [part.strip().upper() for part in text.split(",") if part.strip()]


def _positive(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ad-audit",
        description="Audit an Active Directory domain export (or a live read-only LDAP query) for risky settings.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run the checks")
    source = scan.add_argument_group("offline input")
    source.add_argument(
        "-i",
        "--input",
        action="append",
        type=Path,
        default=[],
        metavar="PATH",
        help="LDIF or JSON export, or a folder of them (repeatable)",
    )
    source.add_argument("--domain", help="domain name to show in reports (default: taken from the DNs)")

    live = scan.add_argument_group("live mode (read-only)")
    live.add_argument("--live", action="store_true", help="query a domain controller over LDAP")
    live.add_argument("--server", help="domain controller host name")
    live.add_argument("--base-dn", help="search base, e.g. DC=corp,DC=example")
    live.add_argument("--port", type=int)
    live.add_argument("--tls", choices=["ldaps", "starttls", "none"], default="ldaps")
    live.add_argument(
        "--allow-plaintext",
        action="store_true",
        help="required together with --tls none; credentials are sent unencrypted",
    )
    live.add_argument("--ca-file", help="CA bundle used to verify the server certificate")
    live.add_argument("--no-verify", action="store_true", help="do not verify the server certificate")
    live.add_argument("--auth", choices=["auto", "simple", "ntlm"], default="auto")
    live.add_argument("--page-size", type=_positive, default=500)

    output = scan.add_argument_group("output")
    output.add_argument("-f", "--format", choices=sorted(RENDERERS), default="table")
    output.add_argument("-o", "--out", type=Path, help="write the report to a file")
    output.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide lower findings")
    output.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        default="high",
        help="exit with 1 when a finding at or above this severity exists (default: high)",
    )

    tuning = scan.add_argument_group("checks")
    tuning.add_argument("--only", type=_ids, help="comma separated check ids to run")
    tuning.add_argument("--skip", type=_ids, help="comma separated check ids to skip")
    tuning.add_argument("--stale-days", type=_positive, default=90)
    tuning.add_argument("--password-age-days", type=_positive, default=365)
    tuning.add_argument("--krbtgt-days", type=_positive, default=180)
    tuning.add_argument("--as-of", help="evaluate ages against this date instead of now (YYYY-MM-DD)")

    sub.add_parser("checks", help="list the available checks")
    return parser


def _as_of(text: str | None) -> datetime:
    if not text:
        return datetime.now(UTC)
    try:
        moment = parse_ad_time(text if "T" in text or len(text) > 10 else f"{text}T00:00:00+00:00")
    except TimeFormatError as exc:
        raise InputError(f"--as-of: {exc}") from exc
    if moment is None:
        raise InputError("--as-of: invalid date")
    return moment


def _load(args: argparse.Namespace):
    if args.live:
        if args.input:
            raise InputError("use either --input or --live, not both")
        if not args.server or not args.base_dn:
            raise InputError("--live needs --server and --base-dn")
        if args.tls == "none" and not args.allow_plaintext:
            raise InputError("--tls none sends the password in clear text; add --allow-plaintext to accept that")
        from .live import LiveSettings, get_credentials, load_live

        settings = LiveSettings(
            server=args.server,
            base_dn=args.base_dn,
            port=args.port,
            tls=args.tls,
            ca_file=args.ca_file,
            verify=not args.no_verify,
            auth=args.auth,
            page_size=args.page_size,
        )
        directory = load_live(settings, get_credentials())
        return directory, f"ldap://{args.server}/{args.base_dn}"
    if not args.input:
        raise InputError("give at least one --input file or use --live")
    directory = load_paths(args.input, args.domain)
    return directory, ", ".join(str(p) for p in args.input)


def scan(args: argparse.Namespace) -> int:
    directory, source = _load(args)
    if args.domain:
        directory.name = args.domain.lower()
    ctx = Context(
        directory,
        _as_of(args.as_of),
        Thresholds(args.stale_days, args.password_age_days, args.krbtgt_days),
    )
    try:
        findings = run_checks(ctx, args.only, args.skip)
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    result = AuditResult(
        domain=directory.name or "unknown",
        source=source,
        as_of=ctx.now,
        stats=directory.stats(),
        findings=findings,
        score=score(findings),
        checks_run=sorted(set(args.only or REGISTRY) - set(args.skip or [])),
    )
    shown = result.at_least(Severity.parse(args.min_severity))
    text = RENDERERS[args.format](result, shown)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"report written to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.fail_on != "never" and result.at_least(Severity.parse(args.fail_on)):
        return 1
    return 0


def list_checks() -> int:
    width = max(len(c.title) for c in REGISTRY.values())
    print(f"{'ID':<8}  {'SEVERITY':<8}  {'ATT&CK':<9}  TITLE")
    for check in REGISTRY.values():
        print(f"{check.id:<8}  {check.severity.name:<8}  {check.attack or '-':<9}  {check.title:<{width}}".rstrip())
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "checks":
            return list_checks()
        return scan(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
