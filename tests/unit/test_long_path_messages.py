"""Every message of the host-key store and the dump writer that names a path shows it bounded, so that a long path
never displaces the diagnosis around it. One case per message, each reached through the public entry point."""

import errno
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from unifiwifioptimizer.adapters.ssh.hostkeys import (
    LOCK_NAME,
    MAX_STORE_BYTES,
    KnownHostEntry,
    KnownHostsStore,
    KnownHostsWriter,
)
from unifiwifioptimizer.adapters.unifi.dump import DumpWriter
from unifiwifioptimizer.domain.errors import (
    MAX_PATH_CHARS,
    ConfigError,
    HostKeyTrustError,
    LocatedError,
    UwoError,
)
from unifiwifioptimizer.report.safe_text import bounded_path

ALIAS = "uwo-" + "0" * 32
ONE = KnownHostEntry(ALIAS, "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIOjUB1jvTyzzxOz7pQZ6E9IqCMa6SnNb7sH2hfVGwBTv")
OTHER = KnownHostEntry(ALIAS, "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")


def long_directory(tmp_path: Path) -> Path:
    """A real directory whose path is far over `MAX_PATH_CHARS`, with components under `NAME_MAX`."""
    directory = tmp_path / ("a" * 200) / ("b" * 200)
    directory.mkdir(parents=True)
    directory.chmod(0o700)
    assert len(str(directory)) > MAX_PATH_CHARS + 100
    return directory


def line_of(entry: KnownHostEntry) -> str:
    return entry.line + "\n"


def store_file(directory: Path, text: bytes | None = None) -> Path:
    path = directory / "known_hosts"
    if text is not None:
        path.write_bytes(text)
        path.chmod(0o600)
    return path


def raises(call: Callable[[], object]) -> str:
    """The text the user reads after the location: a located error's detail, otherwise the whole message."""
    with pytest.raises((ConfigError, HostKeyTrustError)) as raised:
        call()
    error: UwoError = raised.value
    return error.detail if isinstance(error, LocatedError) else str(error)


def reason(code: int) -> str:
    return os.strerror(code)


def a_pipe(path: Path) -> Path:
    os.mkfifo(path, 0o600)
    return path


# Each case builds the failing situation under a long directory and returns the call, the path the message must show
# bounded and the whole message with `{}` where that path stands.
def not_a_file_before_the_read(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    path = store_file(directory)
    path.mkdir()
    return KnownHostsStore(path).refuse_a_target_that_is_no_file, path, "{} is not a regular file"


def directory_that_cannot_be_opened(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    store = KnownHostsStore(store_file(directory))
    real_open = os.open

    def refusing(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if flags & os.O_DIRECTORY:
            raise PermissionError(errno.EACCES, reason(errno.EACCES))
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    mp.setattr(os, "open", refusing)
    return store.entries, directory, f"cannot open directory {{}} ({reason(errno.EACCES)})"


def file_that_cannot_be_opened(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    target = directory / "elsewhere"
    target.write_text("")
    path = directory / "known_hosts"
    path.symlink_to(target)
    return KnownHostsStore(path).entries, path, f"cannot open {{}} ({reason(errno.ELOOP)})"


def file_that_is_a_pipe(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    path = a_pipe(directory / "known_hosts")
    return KnownHostsStore(path).entries, path, "{} is not a regular file"


def file_that_is_too_large(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    path = store_file(directory, b"")
    with path.open("r+b") as handle:
        handle.truncate(MAX_STORE_BYTES + 1)
    return KnownHostsStore(path).entries, path, f"{{}} is larger than {MAX_STORE_BYTES} bytes"


def file_that_is_not_ascii(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    path = store_file(directory, b"\xff\xfe")
    return KnownHostsStore(path).entries, path, "{} is not ASCII"


def several_entries_at_the_swap(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    path = store_file(directory, (line_of(ONE) + line_of(OTHER)).encode())
    return lambda: KnownHostsWriter(path).replace(ONE, ONE), path, f"2 entries are stored for alias {ALIAS} in {{}}"


def directory_that_cannot_be_created(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    blocker = directory / "blocker"
    blocker.write_text("")
    path = blocker / ("c" * 200) / "known_hosts"
    return (
        lambda: KnownHostsWriter(path).add(ONE),
        path.parent,
        f"cannot create directory {{}} ({reason(errno.ENOTDIR)})",
    )


def lock_that_cannot_be_opened(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    target = directory / "elsewhere"
    target.write_text("")
    (directory / LOCK_NAME).symlink_to(target)
    return (
        lambda: KnownHostsWriter(directory / "known_hosts").add(ONE),
        directory / LOCK_NAME,
        f"cannot open lock {{}} ({reason(errno.ELOOP)})",
    )


def lock_that_is_a_pipe(directory: Path, mp: pytest.MonkeyPatch) -> tuple[Callable[[], object], Path, str]:
    a_pipe(directory / LOCK_NAME)
    return (
        lambda: KnownHostsWriter(directory / "known_hosts").add(ONE),
        directory / LOCK_NAME,
        "{} is not a regular file",
    )


STORE_CASES = [
    not_a_file_before_the_read,
    directory_that_cannot_be_opened,
    file_that_cannot_be_opened,
    file_that_is_a_pipe,
    file_that_is_too_large,
    file_that_is_not_ascii,
    several_entries_at_the_swap,
    directory_that_cannot_be_created,
    lock_that_cannot_be_opened,
    lock_that_is_a_pipe,
]


@pytest.mark.parametrize("case", STORE_CASES, ids=lambda case: case.__name__)
def test_a_store_message_shows_its_path_bounded_and_keeps_its_words(
    case: Callable[[Path, pytest.MonkeyPatch], tuple[Callable[[], object], Path, str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call, shown_path, template = case(long_directory(tmp_path), monkeypatch)
    message = raises(call)
    assert str(shown_path) not in message
    assert message == template.replace("{}", bounded_path(str(shown_path)))


def test_the_store_that_names_no_file_shows_a_long_path_bounded() -> None:
    path = Path("/" + "d" * 2000 + "/..")
    message = raises(lambda: KnownHostsStore(path))
    assert message == f"{bounded_path(str(path))} names no file; give the path of the store file"


def test_a_dump_directory_that_cannot_be_opened_shows_its_path_bounded(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    directory = blocker / ("d" * 200) / ("e" * 200)
    message = raises(lambda: DumpWriter(directory).write("x", {}))
    assert message == f"cannot open directory {bounded_path(str(directory))} ({reason(errno.ENOTDIR)})"


def test_a_dump_file_that_cannot_be_opened_shows_its_path_bounded(tmp_path: Path) -> None:
    directory = long_directory(tmp_path)
    (directory / "x.json").symlink_to(directory / "elsewhere")
    message = raises(lambda: DumpWriter(directory).write("x", {}))
    target = directory / "x.json"
    assert message == f"cannot write {bounded_path(str(target))} ({reason(errno.ELOOP)})"


def test_a_dump_file_whose_mode_cannot_be_set_shows_its_path_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = long_directory(tmp_path)

    def failing(fd: int, mode: int) -> None:
        raise PermissionError(errno.EPERM, reason(errno.EPERM))

    monkeypatch.setattr(os, "fchmod", failing)
    message = raises(lambda: DumpWriter(directory).write("x", {}))
    target = directory / "x.json"
    assert message == f"cannot write {bounded_path(str(target))} ({reason(errno.EPERM)})"
