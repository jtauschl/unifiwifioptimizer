"""Argument parsing and dispatch; every subcommand is wired here and nowhere else.

`_exit_code_for` implements the exit-code contract of `cli/exit_codes.py`: configuration and environment
failures end the run before anything is contacted, TLS failures carry their own code, and everything the
tool did not foresee is 1.
"""

import argparse
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from unifiwifioptimizer import __version__
from unifiwifioptimizer.adapters.clock import SystemClock
from unifiwifioptimizer.adapters.ssh.hostkeys import KnownHostsStore, KnownHostsWriter, default_store_path
from unifiwifioptimizer.adapters.ssh.openssh import (
    UNQUOTABLE_PATH,
    OpenSshScanner,
    check_openssh_version,
    is_quotable,
    option_text,
)
from unifiwifioptimizer.adapters.unifi.client import UnifiClient
from unifiwifioptimizer.adapters.unifi.dump import DumpWriter
from unifiwifioptimizer.adapters.unifi.tls import TlsPolicy, observe_fingerprint
from unifiwifioptimizer.app import use_cases
from unifiwifioptimizer.app.run import RunResult, run_analysis
from unifiwifioptimizer.app.trust import (
    TrustOutcome,
    TrustPolicy,
    TrustResult,
    TrustSubject,
    check_host_keys,
    trust_host_keys,
)
from unifiwifioptimizer.cli.console import console
from unifiwifioptimizer.cli.error_line import error_line
from unifiwifioptimizer.cli.exit_codes import SUBCOMMAND_EXITS, ExitCode, epilog
from unifiwifioptimizer.cli.init_command import run_init
from unifiwifioptimizer.cli.printed import printed_commands
from unifiwifioptimizer.cli.progress import StderrProgress
from unifiwifioptimizer.cli.prompt import can_ask, init_prompts, terminal_confirm
from unifiwifioptimizer.config.load import LoadedConfig, load_config
from unifiwifioptimizer.config.loader import expand_user
from unifiwifioptimizer.config.locations import ConfigLocation, default_config_path, resolve_config_location
from unifiwifioptimizer.config.profiles import load_profiles, shipped_profiles_text
from unifiwifioptimizer.config.schema import parse_controller_url
from unifiwifioptimizer.domain.commands import PROGRAM, PrintedCommands
from unifiwifioptimizer.domain.errors import (
    MAX_ERROR_CHARS,
    ConfigError,
    HostKeyTrustError,
    TlsError,
    ToolEnvironmentError,
    UwoError,
)
from unifiwifioptimizer.domain.fingerprints import format_fingerprint
from unifiwifioptimizer.domain.run_status import RunVerdict
from unifiwifioptimizer.domain.scan import TrustStepContext
from unifiwifioptimizer.ports.progress import Phase
from unifiwifioptimizer.report.exit_note import host_key_sentence
from unifiwifioptimizer.report.json import render_json
from unifiwifioptimizer.report.safe_text import bounded_path, safe_text
from unifiwifioptimizer.report.skeleton import render_skeleton
from unifiwifioptimizer.report.style import emphasize, wants_emphasis
from unifiwifioptimizer.report.text import render_overview, render_report, render_site, render_sites

SUBCOMMAND_HELP: dict[str, str] = {
    "run": "analyze every configured site and print recommendations",
    "sites": "list the sites the controller exposes",
    "site": "show one site's access points and WLANs",
    "config": "print a configuration skeleton for a site",
    "init": "create a configuration file from three answers",
    "controller-fingerprint": "print the controller's TLS certificate fingerprint for pinning",
    "trust-host-keys": "record the access points' SSH host keys after verifying them",
}
SITE_SUBCOMMANDS = frozenset({"site", "config"})

Handler = Callable[[argparse.Namespace], ExitCode]


def _path_argument(text: str) -> Path:
    """An empty value is no path: `Path("")` is the working directory, and a printed command that withholds a path
    ends in an empty value, which must stop before any file is read."""
    if not text:
        raise argparse.ArgumentTypeError("needs a value")
    return Path(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description=(
            "RF-tuning and WLAN-baseline recommendations for UniFi access points.\n"
            "It changes no setting on the controller or an access point; a scan briefly\n"
            "takes each radio off-channel."
        ),
        epilog=epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM} {__version__}")
    # `--known-hosts` belongs to two subcommands; every handler builds its printed commands from the same namespace.
    parser.set_defaults(known_hosts=None)
    parser.add_argument(
        "--config-file",
        type=_path_argument,
        metavar="PATH",
        help="configuration file (default: $XDG_CONFIG_HOME/%(prog)s/config.yaml)",
    )
    parser.add_argument(
        "--dump-api",
        type=_path_argument,
        metavar="DIR",
        help="write what was read from each endpoint (models, masked) into DIR",
    )
    parser.add_argument(
        "--profiles-file",
        type=_path_argument,
        metavar="PATH",
        help="WLAN profiles that extend or replace the shipped ones (default: profiles.yaml beside the config file)",
    )
    subparsers = parser.add_subparsers(dest="subcommand", metavar="<subcommand>", required=True)
    for name, help_text in SUBCOMMAND_HELP.items():
        sub = subparsers.add_parser(
            name,
            help=help_text,
            description=help_text,
            epilog=epilog(name) if name in SUBCOMMAND_EXITS else None,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        sub.set_defaults(subparser=sub)
        if name == "config":
            sub.add_argument("site", nargs="?", help="site id (or its description when unambiguous)")
            sub.add_argument("--profiles", action="store_true", help="print the effective WLAN profiles instead")
        elif name in SITE_SUBCOMMANDS:
            sub.add_argument("site", help="site id (or its description when unambiguous)")
        if name == "run":
            sub.add_argument(
                "--site", action="append", default=[], metavar="ID", help="only this configured site (repeatable)"
            )
            sub.add_argument("--json", action="store_true", help="print one JSON document instead of the text report")
            sub.add_argument(
                "--extended", action="store_true", help="propose a bounded site-wide channel plan from existing scans"
            )
            sub.add_argument(
                "--details",
                action="store_true",
                help="print the full text evidence instead of the summary (ignored with --json)",
            )
            sub.add_argument(
                "--no-scan", action="store_true", help="analyze the controller side only, no neighbor scans"
            )
            sub.add_argument(
                "--clients", action="store_true", help="read the associated clients (signal only, no identities)"
            )
            _add_known_hosts_option(sub)
        if name == "controller-fingerprint":
            sub.add_argument("--url", help="controller URL when no configuration file exists yet")
        if name == "trust-host-keys":
            sub.add_argument("--site", required=True, help="site id (or its description when unambiguous)")
            sub.add_argument(
                "--ap", action="append", default=[], metavar="NAME", help="only this access point (repeatable)"
            )
            sub.add_argument(
                "--yes",
                action="store_true",
                help="store or replace keys that match the configuration pin or the controller without asking",
            )
            sub.add_argument(
                "--accept-unverified",
                action="store_true",
                help="store new keys nothing can verify (trust on first use) without asking; never replaces a key",
            )
            _add_known_hosts_option(sub)
    return parser


def _add_known_hosts_option(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--known-hosts",
        type=_path_argument,
        metavar="PATH",
        help="host-key store (default: $XDG_STATE_HOME/unifiwifioptimizer/known_hosts)",
    )


def _known_hosts_path(args: argparse.Namespace, environ: Mapping[str, str]) -> Path:
    """The store of this run, judged at the boundary before anything is contacted: ssh must be able to quote it, and a
    path the person named must also name a file."""
    path: Path = default_store_path(environ) if args.known_hosts is None else args.known_hosts
    # ssh receives the store as a quoted option value and a quote cannot be quoted; the effective path decides, so a
    # quoted state directory or working directory is refused here and not as a missing tool at the first scan.
    text = option_text(path)
    if not is_quotable(text):
        shown = bounded_path(text)
        if args.known_hosts is None:
            raise ConfigError(
                "known_hosts",
                f"{UNQUOTABLE_PATH}: {shown}; set XDG_STATE_HOME to a usable path, or unset it and use a usable HOME",
            )
        args.subparser.error(f"argument --known-hosts: {UNQUOTABLE_PATH} (resolved to {shown})")
    if args.known_hosts is not None:
        KnownHostsStore(path).refuse_a_target_that_is_no_file()
    return path


def _commands(args: argparse.Namespace) -> PrintedCommands:
    return printed_commands(args.config_file, args.known_hosts)


def _client(
    loaded: LoadedConfig, args: argparse.Namespace, commands: PrintedCommands
) -> tuple[UnifiClient, DumpWriter | None]:
    controller = loaded.config.controller
    policy = TlsPolicy.from_options(controller.ca_cert, controller.cert_fingerprint)
    dump = DumpWriter(args.dump_api) if args.dump_api is not None else None
    client = UnifiClient(controller, policy, commands, observe_unknown_keys=dump.observe_unknown_keys if dump else None)
    return client, dump


def _sites(args: argparse.Namespace) -> ExitCode:
    commands = _commands(args)
    loaded = load_config(args.config_file, commands)
    _warn_legacy(loaded)
    client, dump = _client(loaded, args, commands)
    overview = use_cases.list_sites(client)
    if dump is not None:
        dump.write("self/sites", overview)
    print(render_sites(overview), end="")
    return ExitCode.OK


def _site(args: argparse.Namespace) -> ExitCode:
    commands = _commands(args)
    loaded = load_config(args.config_file, commands)
    _warn_legacy(loaded)
    client, dump = _client(loaded, args, commands)
    overview = use_cases.show_site(client, args.site)
    if dump is not None:
        dump.write(f"s/{overview.site.id}", overview)
    print(render_site(overview), end="")
    return ExitCode.OK


def _config(args: argparse.Namespace) -> ExitCode:
    if args.profiles:
        if args.site is not None:
            args.subparser.error("--profiles prints the profiles; it takes no site")
        location = resolve_config_location(args.config_file)
        _warn_legacy_location(location)
        return _print_profiles(args.profiles_file, location)
    if args.site is None:
        args.subparser.error("config needs a site id, or --profiles")
    commands = _commands(args)
    loaded = load_config(args.config_file, commands)
    _warn_legacy(loaded)
    client, dump = _client(loaded, args, commands)
    overview = use_cases.show_site(client, args.site, with_mgmt=True)
    if dump is not None:
        dump.write(f"s/{overview.site.id}/config", overview)
    print(render_skeleton(overview), end="")
    return ExitCode.OK


def _print_profiles(override: Path | None, location: ConfigLocation) -> ExitCode:
    """The shipped profiles as shipped (their comments carry the evidence tiers), then the override file as
    validated, so what is printed is exactly what the check compares against."""
    loaded = load_profiles(override, location)
    _print_lines(shipped_profiles_text())
    if loaded.override_path is not None and loaded.override_text is not None:
        print(f"\n# --- overrides from {bounded_path(str(loaded.override_path))} ---")
        _print_lines(loaded.override_text)
    return ExitCode.OK


def _print_lines(text: str) -> None:
    # Line by line: the sanitizer treats a newline as a control character.
    for line in text.splitlines():
        print(safe_text(line, max_chars=MAX_ERROR_CHARS))


def _init(args: argparse.Namespace) -> ExitCode:
    # Never the legacy file: `init` creates a configuration and must not point at, or invite deleting, an old one.
    target = expand_user(args.config_file) if args.config_file is not None else default_config_path()
    prompt, secret_prompt = init_prompts()
    try:
        path = run_init(target, prompt=prompt, secret_prompt=secret_prompt)
    except EOFError:
        raise ToolEnvironmentError(
            "the input of init ended before the setup was finished; give all three answers"
        ) from None
    console.line(
        f"{PROGRAM}: wrote {bounded_path(str(path))} (mode 0600); "
        f"{_commands(args).config('<site-id>')} prints the skeleton of a site to "
        "append to it"
    )
    return ExitCode.OK


def _controller_fingerprint(args: argparse.Namespace) -> ExitCode:
    if args.url is not None:
        host, port = parse_controller_url(args.url, "--url")
    else:
        controller = load_config(args.config_file, _commands(args)).config.controller
        host, port = controller.host, controller.port
    digest = observe_fingerprint(host, port)
    print(format_fingerprint(digest))
    console.line(
        f"{PROGRAM}: this is what {host}:{port} presented right now (trust on first use); "
        "compare it against the controller's own certificate view before pinning it as controller.cert_fingerprint"
    )
    return ExitCode.OK


def _trust_host_keys(args: argparse.Namespace) -> ExitCode:
    commands = _commands(args)
    store = _known_hosts_path(args, os.environ)
    loaded = load_config(args.config_file, commands)
    _warn_legacy(loaded)
    client, _ = _client(loaded, args, commands)
    writer = KnownHostsWriter(store)

    def show(result: TrustResult) -> None:
        # The result is on stdout; a question left open on stderr ends first.
        console.end_line()
        print(_result_line(result), flush=True)

    report = trust_host_keys(
        client, loaded, writer, args.site, args.ap,
        assume_yes=args.yes, accept_unverified=args.accept_unverified, confirm=terminal_confirm,
        report=show,
        commands=commands, progress=StderrProgress(),
    )  # fmt: skip
    failed = sum(1 for result in report.results if result.outcome is TrustOutcome.FAILED)
    if failed:
        noun = "access point" if failed == 1 else "access points"
        console.line(
            f"{PROGRAM}: exit {int(ExitCode.HOST_KEY)}: site {safe_text(report.site_id)}: {failed} {noun} failed; the "
            "result lines name each reason and its next step"
        )
    return ExitCode.HOST_KEY if report.failed else ExitCode.OK


def _result_line(result: TrustResult) -> str:
    """The step is the end of the line and a command in it must stay whole, so the cut falls on what comes before it.
    The access point's name, which the controller chose, has its own bound and takes at most `MAX_CHARS` of the line."""
    basis = f" ({result.basis})" if result.basis is not None else ""
    detail = f" {result.detail}" if result.detail else ""
    step = safe_text(f"; {result.next_step}" if result.next_step else "", max_chars=MAX_ERROR_CHARS)
    name = safe_text(result.ap_name)
    reason = f": {result.outcome}{basis}{detail}"
    return name + safe_text(reason, max_chars=MAX_ERROR_CHARS - len(step) - len(name)) + step


def _host_key_gate(
    args: argparse.Namespace, environ: Mapping[str, str], commands: PrintedCommands, progress: StderrProgress
) -> Callable[[Sequence[TrustSubject]], None]:
    """The questions a scanning `run` asks before its first scan; the answers come from the terminal only. The store
    path is resolved and judged when the gate runs, which only a scanning site causes, so a run that scans nothing
    never judges it."""
    policy = TrustPolicy(
        assume_yes=False,
        accept_unverified=False,
        confirm=terminal_confirm,
        commands=commands,
    )

    def gate(subjects: Sequence[TrustSubject]) -> None:
        writer = KnownHostsWriter(_known_hosts_path(args, environ))
        check_host_keys(
            subjects, writer, policy, lambda result: console.line(f"{PROGRAM}: {_result_line(result)}"), progress
        )

    return gate


def _warn_legacy(loaded: LoadedConfig) -> None:
    _warn_legacy_location(loaded.location)


def _warn_legacy_location(location: ConfigLocation) -> None:
    if location.legacy:
        console.line(
            f"{PROGRAM}: reading the legacy configuration at {bounded_path(str(location.path))}; "
            f"move it to {bounded_path(str(default_config_path()))} "
            "and keep it private (chmod 600) before you uninstall 0.4.x, whose uninstaller deletes the old directory "
            "(a profiles.yaml in the legacy directory is not read)"
        )


def _check_environment(args: argparse.Namespace, environ: Mapping[str, str]) -> None:
    """Runs only when a site scans: the store ssh will use and the ssh that will run the scans."""
    _known_hosts_path(args, environ)
    check_openssh_version(environ)


def _run(args: argparse.Namespace) -> ExitCode:
    commands = _commands(args)
    if args.known_hosts is not None:
        _known_hosts_path(args, os.environ)
    progress = StderrProgress()
    progress.phase_started(Phase.CONFIG, None)
    loaded = load_config(args.config_file, commands)
    _warn_legacy(loaded)
    profiles = load_profiles(args.profiles_file, loaded.location).profiles
    client, dump = _client(loaded, args, commands)
    # One environment for the version check and the scans, so `ssh -V` judges the `ssh` the scan will run.
    environ = dict(os.environ)
    try:
        result = run_analysis(
            loaded,
            profiles,
            client,
            lambda: OpenSshScanner(KnownHostsStore(_known_hosts_path(args, environ)), environ=environ),
            SystemClock(),
            time.sleep,
            progress,
            commands=commands,
            sites=args.site or None,
            with_clients=args.clients,
            skip_scan=args.no_scan,
            extended=args.extended,
            tool_version=__version__,
            environment_check=lambda: _check_environment(args, environ),
            host_key_gate=_host_key_gate(args, environ, commands, progress) if _can_ask_host_keys(args) else None,
        )
    finally:
        progress.finish()
    if dump is not None:
        for report in result.reports:
            dump.write(f"s/{report.site_id}/run", report)
    code = exit_code_for_run(result)
    if args.json:
        print(render_json(result.reports), end="")
    else:
        paint = emphasize if wants_emphasis(sys.stdout, environ) else str
        steps = TrustStepContext(gate_ran=result.host_key_gate_ran, commands=commands)
        render = render_report if args.details else render_overview
        for report, status in zip(result.reports, result.statuses, strict=True):
            print(paint(render(report, steps=steps, status=status, exit_code=int(code))), end="")
    for line in exit_lines(result, commands, code):
        console.line(line)
    return code


def exit_lines(result: RunResult, commands: PrintedCommands, code: ExitCode) -> list[str]:
    """The run's exit code `code`, said in words: one line per site that causes it. A site that is only partial gets
    no line in a run that exits 5, since the process does not return 6."""
    if code is ExitCode.HOST_KEY:
        return _host_key_lines(result, commands, code)
    if code is ExitCode.PARTIAL:
        return [
            safe_text(
                f"{PROGRAM}: exit {int(code)}: site {outcome.site_id}: partial result "
                f"({', '.join(reason.words for reason in outcome.partial_reasons)})",
                max_chars=MAX_ERROR_CHARS,
            )
            for outcome in result.outcomes
            if outcome.partial_reasons
        ]
    return []


def _host_key_lines(result: RunResult, commands: PrintedCommands, code: ExitCode) -> list[str]:
    """Exit 5: per site that had no verifiable access point, the host-key failures with their steps."""
    context = TrustStepContext(gate_ran=result.host_key_gate_ran, commands=commands)
    return [
        safe_text(
            f"{PROGRAM}: exit {int(code)}: site {outcome.site_id}: "
            f"{host_key_sentence(outcome.site_id, outcome.host_key_failures, context)}",
            max_chars=MAX_ERROR_CHARS,
        )
        for outcome in result.outcomes
        if outcome.no_verifiable_ap
    ]


def _can_ask_host_keys(args: argparse.Namespace) -> bool:
    # A report on stdout that is piped or redirected, or a pager, competes with the question for the terminal.
    return not args.no_scan and can_ask() and sys.stdout.isatty()


def exit_code_for_run(result: RunResult) -> ExitCode:
    """The exit-code contract for a completed run: 5 only when a site's host keys kept every access point
    unverified, 6 for any partial result, else 0; the pre-scan aborts raise and are mapped by `_exit_code_for`."""
    verdict = result.verdict
    if verdict is RunVerdict.NO_VERIFIABLE_AP:
        return ExitCode.HOST_KEY
    if verdict is RunVerdict.PARTIAL:
        return ExitCode.PARTIAL
    return ExitCode.OK


HANDLERS: dict[str, Handler] = {
    "run": _run,
    "sites": _sites,
    "site": _site,
    "config": _config,
    "init": _init,
    "controller-fingerprint": _controller_fingerprint,
    "trust-host-keys": _trust_host_keys,
}


def _exit_code_for(exc: UwoError) -> ExitCode:
    if isinstance(exc, ConfigError):
        return ExitCode.CONFIG
    if isinstance(exc, TlsError):
        return ExitCode.TLS
    if isinstance(exc, HostKeyTrustError):
        return ExitCode.HOST_KEY
    if isinstance(exc, ToolEnvironmentError):
        return ExitCode.ENVIRONMENT
    return ExitCode.UNEXPECTED_ERROR


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(HANDLERS[args.subcommand](args))
    except UwoError as exc:
        console.line(error_line(exc))
        return int(_exit_code_for(exc))
    except KeyboardInterrupt:
        console.line(f"{PROGRAM}: interrupted")
        return int(ExitCode.INTERRUPTED)
