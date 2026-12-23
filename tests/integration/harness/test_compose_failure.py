"""A failed `docker compose` call names its cause: the log of a failed build is on stdout, the summary on stderr."""

import subprocess

import pytest

from tests.integration.harness.conftest import ComposeError, compose, failure_text

pytestmark = pytest.mark.integration


def completed(stdout: bytes, stderr: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(["docker", "compose", "build", "ap"], 1, stdout=stdout, stderr=stderr)


def test_a_failure_text_carries_the_argv_and_both_streams() -> None:
    text = failure_text(completed(b"ERROR: unable to select packages\n", b"failed to solve: exit code: 2\n"))
    assert text.startswith("docker compose build ap exited with status 1")
    assert "--- stdout ---\nERROR: unable to select packages" in text
    assert "--- stderr ---\nfailed to solve: exit code: 2" in text


def test_an_empty_stream_is_named_and_a_binary_one_is_decoded() -> None:
    text = failure_text(completed(b"", b"\xff\xfe broken"))
    assert "--- stdout ---\n(empty)" in text
    assert "broken" in text


def test_a_long_stream_keeps_its_end() -> None:
    body = "first line\n" + "x" * 10000 + "\nthe failing step"
    text = failure_text(completed(body.encode(), b""))
    assert f"--- stdout ---\n[cut]\n{body[-4000:]}\n--- stderr ---\n(empty)" in text
    assert "first line" not in text


def test_a_failed_compose_call_raises_with_its_output() -> None:
    with pytest.raises(ComposeError) as raised:
        compose("up", "--no-such-flag")
    assert "unknown flag" in str(raised.value)
    assert "exited with status" in str(raised.value)


def test_an_unchecked_failed_compose_call_returns_what_it_printed() -> None:
    result = compose("up", "--no-such-flag", check=False)
    assert result.returncode != 0
    assert b"unknown flag" in result.stderr
