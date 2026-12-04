"""One version of each gate tool, in the local gate and in the hosted toolchain.

The pre-push gate and the hosted jobs run the same checks; two versions of a tool would apply different rules,
so a push the local gate passes could fail the hosted run, or the reverse. The text rules read `dev` and the
workflow files; they pin that every install and every check names the one version, not that the shell runs
them: the refusal itself is executed below against stand-in tools. A tool added to `dev` without a pin is not
visible to a text rule; the sweep over the function bodies covers the four tools the gate runs today. It reads
function bodies only: a call hidden in a string run by `sh -c` or `eval`, made by path, or placed in a one-line
function or in top-level code is outside it, and so is a download by anything other than `curl`.
"""

import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEV = (ROOT / "dev").read_text(encoding="utf-8")
ACTION = (ROOT / ".github" / "actions" / "toolchain" / "action.yml").read_text(encoding="utf-8")
SOURCES = {"action.yml": ACTION} | {
    path.name: path.read_text(encoding="utf-8") for path in sorted((ROOT / ".github" / "workflows").glob("*.yml"))
}

INSTALLS = {
    "SHFMT_VERSION": r"go install mvdan\.cc/sh/v3/cmd/shfmt@v(\S+)",
    "ACTIONLINT_VERSION": r"go install github\.com/rhysd/actionlint/cmd/actionlint@v(\S+)",
    "SHELLCHECK_VERSION": r"koalaman/shellcheck/releases/download/v([\d.]+)/shellcheck-v\1\.linux\.x86_64\.tar\.xz",
    "GITLEAKS_VERSION": r"gitleaks/gitleaks/releases/download/v([\d.]+)/gitleaks_\1_linux_x64\.tar\.gz",
}
INSTALL_MENTIONS = {
    "SHFMT_VERSION": r"go install mvdan\.cc/sh/v3/cmd/shfmt",
    "ACTIONLINT_VERSION": r"go install github\.com/rhysd/actionlint/cmd/actionlint",
    "SHELLCHECK_VERSION": r"koalaman/shellcheck/releases/download/",
    "GITLEAKS_VERSION": r"gitleaks/gitleaks/releases/download/",
}
TOOLS = {
    "shfmt": "SHFMT_VERSION",
    "shellcheck": "SHELLCHECK_VERSION",
    "actionlint": "ACTIONLINT_VERSION",
    "gitleaks": "GITLEAKS_VERSION",
}
CHECKS: dict[str, list[tuple[str, str | None]]] = {
    "cmd_bootstrap": [
        ("require_shellcheck", None),
        ("require_shfmt", None),
        ("require_actionlint", None),
        ("require_gitleaks", None),
    ],
    "cmd_shellcheck": [("require_shellcheck", r"^  shellcheck -x"), ("require_shfmt", r"^  unformatted=\$\(shfmt -l")],
    "cmd_format": [("require_shfmt", r"^  shfmt -w")],
    "cmd_actionlint": [("require_actionlint", r"^  actionlint \|\|"), ("require_shellcheck", r"^  actionlint \|\|")],
    "cmd_gitleaks": [("require_gitleaks", r"^  gitleaks git")],
}
TRAILING_COMMENT = re.compile(r"(?:^|\s)#.*$")
TOOL_WORD = re.compile(r"(?<![\w/.-])(?:shellcheck|shfmt|actionlint|gitleaks)(?![\w.-])")
QUOTED_WITHOUT_SUBSHELL = re.compile(r"\"(?:[^\"\\$]|\\.|\$(?!\())*\"|'[^']*'")


def pin(variable: str) -> str:
    found = re.findall(rf"^{variable}=(\S+)$", DEV, re.MULTILINE)
    assert len(found) == 1, found
    return str(found[0])


def joined(text: str) -> str:
    return text.replace("\\\n", " ")


def function_body(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}$", DEV, re.MULTILINE | re.DOTALL)
    assert match is not None, name
    return match.group(1)


@pytest.mark.parametrize(("variable", "install"), INSTALLS.items())
def test_each_gate_tool_is_one_version_in_the_dev_wrapper_and_the_toolchain_action(variable: str, install: str) -> None:
    assert re.findall(install, ACTION) == [pin(variable)]
    for name, text in SOURCES.items():
        assert len(re.findall(INSTALL_MENTIONS[variable], text)) == len(re.findall(install, text)), name
        assert set(re.findall(install, text)) <= {pin(variable)}, name


def test_the_shellcheck_archive_member_carries_the_pinned_version() -> None:
    version = re.escape(pin("SHELLCHECK_VERSION"))
    member = rf"tar -xJf shellcheck\.tar\.xz --strip-components=1 shellcheck-v{version}/shellcheck$"
    assert re.search(member, ACTION, re.MULTILINE)


def test_every_download_is_an_archive_checked_against_a_checksum_before_it_is_unpacked() -> None:
    archives = []
    for name, text in SOURCES.items():
        script = joined(text)
        names = re.findall(r'\bcurl\b[^\n]* -o "?(?:\$RUNNER_TEMP/)?([\w.]+\.tar\.\w+)"?', script)
        assert len(re.findall(r"\bcurl\b", script)) == len(names), name
        for archive in names:
            archives.append(archive)
            checks = [
                m.start()
                for m in re.finditer(
                    rf'^\s*echo "[0-9a-f]{{64}}  {re.escape(archive)}" \| sha256sum -c -$', script, re.MULTILINE
                )
            ]
            unpacks = [m.start() for m in re.finditer(rf"\btar -x\w+ {re.escape(archive)}\b", script)]
            assert len(checks) == len(unpacks) == names.count(archive), (name, archive)
            assert all(check < unpack for check, unpack in zip(checks, unpacks, strict=True)), (name, archive)
    assert sorted(archives) == ["gitleaks.tar.gz", "gitleaks.tar.gz", "shellcheck.tar.xz"]


def test_no_workflow_or_action_installs_a_gate_tool_from_a_package_manager_or_an_unpinned_version() -> None:
    for name, text in SOURCES.items():
        assert not re.search(r"\b(?:apt-get|apt|snap|brew|pipx)\b[^\n]*\binstall\b", joined(text)), name
        assert not re.search(r"\bgo install \S+@(?!v\d)", text), name


def test_each_check_and_the_bootstrap_require_the_tools_they_run_before_they_run_them() -> None:
    for function, requirements in CHECKS.items():
        body = function_body(function)
        for helper, first_call in requirements:
            required = re.search(rf"^  {helper}$", body, re.MULTILINE)
            assert required is not None, (function, helper)
            if first_call is not None:
                call = re.search(first_call, body, re.MULTILINE)
                assert call is not None and required.start() < call.start(), (function, helper)


def test_no_other_function_of_the_wrapper_runs_a_gate_tool() -> None:
    functions = re.findall(r"^(\w+)\(\) \{$", DEV, re.MULTILINE)
    for function in functions:
        if function.startswith("require_") or function in CHECKS:
            continue
        code = [line for line in function_body(function).splitlines() if not line.lstrip().startswith("#")]
        assert not any(
            TOOL_WORD.search(TRAILING_COMMENT.sub("", QUOTED_WITHOUT_SUBSHELL.sub('""', line))) for line in code
        ), function


def stand_in(directory: Path, name: str, answer: str | int) -> None:
    reply = f"printf '%s\\n' {shlex.quote(answer)}; exit 0" if isinstance(answer, str) else f"exit {answer}"
    script = directory / name
    script.write_text(
        f'#!/bin/sh\ncase "$1" in --version|-version|version) {reply} ;; esac\nexit 0\n', encoding="utf-8"
    )
    script.chmod(0o755)


def run_dev(
    tmp_path: Path, check: str, tools: Mapping[str, str | int], *, bare_path: bool = False
) -> subprocess.CompletedProcess[str]:
    bin_dir = Path(tempfile.mkdtemp(dir=tmp_path))
    for name, answer in tools.items():
        stand_in(bin_dir, name, answer)
    if bare_path:
        (bin_dir / "dirname").symlink_to(shutil.which("dirname") or "dirname")
    path = str(bin_dir) if bare_path else f"{bin_dir}:/usr/bin:/bin"
    bash = shutil.which("bash") or "bash"
    return subprocess.run(
        [bash, "dev", check],
        cwd=ROOT,
        env={"PATH": path, "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )


def right(tool: str) -> str:
    return f"version: {pin(TOOLS[tool])}" if tool == "shellcheck" else pin(TOOLS[tool])


@pytest.mark.parametrize(
    ("check", "tool"),
    [("shellcheck", "shellcheck"), ("actionlint", "actionlint"), ("gitleaks", "gitleaks"), ("shellcheck", "shfmt")],
)
def test_a_gate_tool_at_another_version_is_refused_with_the_pin_and_the_version_found(
    tmp_path: Path, check: str, tool: str
) -> None:
    tools = {name: right(name) for name in ("shellcheck", "actionlint", "gitleaks", "shfmt")}
    tools[tool] = "version: 0.0.1" if tool == "shellcheck" else "0.0.1"
    result = run_dev(tmp_path, check, tools)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"{tool} {pin(TOOLS[tool])} required; found " in result.stderr


@pytest.mark.parametrize("prefix", ["", "v"])
def test_a_gate_tool_at_the_pinned_version_passes_with_or_without_the_go_prefix(tmp_path: Path, prefix: str) -> None:
    with_shellcheck = {"shellcheck": right("shellcheck"), "actionlint": prefix + right("actionlint")}
    result = run_dev(tmp_path, "actionlint", with_shellcheck)
    assert result.returncode == 0, result.stdout + result.stderr
    result = run_dev(tmp_path, "gitleaks", {"gitleaks": prefix + right("gitleaks")})
    assert result.returncode == 0, result.stdout + result.stderr
    result = run_dev(tmp_path, "shellcheck", {"shellcheck": right("shellcheck"), "shfmt": prefix + right("shfmt")})
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_refusal_prints_what_the_tool_reported_not_a_cut_version(tmp_path: Path) -> None:
    result = run_dev(tmp_path, "gitleaks", {"gitleaks": "version is set by build process"})
    assert result.returncode == 1
    assert f"gitleaks {pin('GITLEAKS_VERSION')} required; found version is set by build process" in result.stderr


def test_a_version_line_that_is_not_there_is_refused_and_says_so(tmp_path: Path) -> None:
    result = run_dev(tmp_path, "shellcheck", {"shellcheck": "release: 0.12.0"})
    assert result.returncode == 1
    assert f"shellcheck {pin('SHELLCHECK_VERSION')} required; found no version line" in result.stderr


def test_a_gate_tool_whose_version_cannot_be_read_is_refused_by_name(tmp_path: Path) -> None:
    result = run_dev(tmp_path, "gitleaks", {"gitleaks": 3})
    assert result.returncode == 1
    assert "gitleaks: could not read its version" in result.stderr


def test_a_missing_gate_tool_is_refused_with_its_install_hint(tmp_path: Path) -> None:
    result = run_dev(tmp_path, "gitleaks", {}, bare_path=True)
    assert result.returncode == 1
    assert (
        f"gitleaks not installed (https://github.com/gitleaks/gitleaks/releases/tag/v{pin('GITLEAKS_VERSION')})"
        in result.stderr
    )
