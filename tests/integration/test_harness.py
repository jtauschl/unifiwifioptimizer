"""The Docker harness must be reachable and pinned; absence is an error, never a skip."""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

DOCKER_DIR = Path(__file__).resolve().parents[2] / "docker"
COMPOSE_FILE = DOCKER_DIR / "compose.yaml"
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)
_APK_PIN_RE = re.compile(r"[a-z0-9][a-z0-9._+-]*=[A-Za-z0-9._+-]+")
# `apk --arch` with a `--root` of its own resolves either architecture's index from one Alpine image, without
# emulation. The keys come from the image's own key set; signatures stay verified.
_RESOLVE_SCRIPT = """set -eu
root=$(mktemp -d)
mkdir -p "$root/etc/apk/keys"
cp /usr/share/apk/keys/*.pub "$root/etc/apk/keys/"
apk --arch "$ARCH" --root "$root" --initdb --no-cache add >/dev/null
apk --arch "$ARCH" --root "$root" --no-cache --repositories-file /etc/apk/repositories add --simulate "$@"
"""

pytestmark = pytest.mark.integration


def test_docker_daemon_is_reachable() -> None:
    result = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip()


def test_compose_file_is_valid_and_every_base_image_is_pinned_by_digest() -> None:
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "config", "--format", "json"], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    services = yaml.safe_load(result.stdout)["services"]
    assert services
    for name, service in services.items():
        if "build" in service:
            dockerfile = Path(service["build"]["context"]) / service["build"].get("dockerfile", "Dockerfile")
            bases = _FROM_RE.findall(dockerfile.read_text())
            assert bases, f"{name}: Dockerfile without FROM"
            assert all("@sha256:" in base for base in bases), (name, bases)
        else:
            assert "@sha256:" in service["image"], (name, service["image"])


def apk_pins(dockerfile: str) -> tuple[str, tuple[str, ...]]:
    """The one base image and the exact `name=version` pins of the one `apk add` line: the tokens after `apk add`
    up to the first backslash or `&&`, without flags."""
    images = _FROM_RE.findall(dockerfile)
    if len(images) != 1:
        raise ValueError(f"expected exactly one FROM line, found {len(images)}")
    code = [line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")]
    adds = [line for line in code for _ in range(line.count("apk add"))]
    if len(adds) != 1:
        raise ValueError(f"expected exactly one `apk add`, found {len(adds)}")
    span = re.split(r"\\|&&", adds[0].split("apk add", 1)[1])[0]
    pins = tuple(token for token in span.split() if not token.startswith("-"))
    if not pins:
        raise ValueError("the `apk add` line names no package")
    unpinned = [pin for pin in pins if not _APK_PIN_RE.fullmatch(pin)]
    if unpinned:
        raise ValueError(f"not an exact name=version pin: {unpinned}")
    return images[0], pins


def resolve_pins(image: str, pins: tuple[str, ...], arch: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "run", "--rm", "-e", f"ARCH={arch}", image, "sh", "-c", _RESOLVE_SCRIPT, "sh", *pins],
        capture_output=True,
        text=True,
        timeout=300,
    )


AP_DOCKERFILE = DOCKER_DIR / "ap" / "Dockerfile"
APK_LINE = (
    "RUN apk add --no-cache dropbear=2025.88-r1 openssh-server=10.0_p1-r12 netcat-openbsd=1.229.1-r0 \\\n  && adduser"
)
BASE = "FROM alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8\n"


def test_apk_pins_reads_the_exact_versions_of_the_line_and_skips_its_flags() -> None:
    image, pins = apk_pins(BASE + APK_LINE + "\n")
    assert image.startswith("alpine:3.22@sha256:")
    assert pins == ("dropbear=2025.88-r1", "openssh-server=10.0_p1-r12", "netcat-openbsd=1.229.1-r0")


@pytest.mark.parametrize(
    "line",
    [
        "RUN apk add dropbear=2025.88-r1 \\\n  && echo done openssh-server\n",
        "RUN apk add dropbear=2025.88-r1 && echo done openssh-server\n",
    ],
    ids=["after-a-continuation", "on-the-same-line"],
)
def test_apk_pins_stop_at_the_next_command(line: str) -> None:
    assert apk_pins(BASE + line)[1] == ("dropbear=2025.88-r1",)


@pytest.mark.parametrize(
    "dockerfile",
    [
        BASE + "RUN apk add --no-cache dropbear openssh-server=10.0_p1-r12\n",
        BASE + "RUN apk add --no-cache dropbear~2025.88 openssh-server=10.0_p1-r12\n",
        BASE + "RUN apk add --no-cache dropbear>=2025.88 openssh-server=10.0_p1-r12\n",
        BASE + "RUN apk add --no-cache\n",
        BASE + "RUN true\n",
        BASE + "RUN apk add dropbear=2025.88-r1 && apk add openssh-server=10.0_p1-r12\n",
        BASE + BASE + "RUN apk add dropbear=2025.88-r1\n",
        BASE + "RUN apk add dropbear=2025.88-r1\nRUN apk add openssh-server=10.0_p1-r12\n",
    ],
    ids=[
        "bare",
        "tilde",
        "at-least",
        "no-package",
        "no-line",
        "two-adds-one-line",
        "two-from",
        "two-lines",
    ],
)
def test_apk_pins_refuses_what_is_not_one_exact_pin_per_package(dockerfile: str) -> None:
    with pytest.raises(ValueError):
        apk_pins(dockerfile)


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_every_apk_pin_of_the_ap_image_resolves_against_the_index(arch: str) -> None:
    image, pins = apk_pins(AP_DOCKERFILE.read_text())
    result = resolve_pins(image, pins, arch)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert f"/{arch}/APKINDEX.tar.gz" in result.stdout, output
    for pin in pins:
        name, version = pin.split("=")
        assert f"Installing {name} ({version})" in result.stdout, output


def test_a_pin_the_index_does_not_serve_is_refused() -> None:
    image, pins = apk_pins(AP_DOCKERFILE.read_text())
    result = resolve_pins(image, ("dropbear=0.0-r0", *pins[1:]), "x86_64")
    assert result.returncode != 0
    assert "breaks: world[dropbear=0.0-r0]" in result.stdout + result.stderr
