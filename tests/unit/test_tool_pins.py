"""One version of each pinned formatter, in the local gate and in the hosted toolchain.

The pre-push gate and the pull-request job format with the same shfmt; two versions would accept different
files, so a push the local gate passes could fail the hosted run, or the reverse.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_shfmt_version_is_one_value_in_the_dev_wrapper_and_the_toolchain_action() -> None:
    dev = re.findall(r"^SHFMT_VERSION=(\S+)$", (ROOT / "dev").read_text(encoding="utf-8"), re.MULTILINE)
    action = re.findall(
        r"go install mvdan\.cc/sh/v3/cmd/shfmt@v(\S+)",
        (ROOT / ".github" / "actions" / "toolchain" / "action.yml").read_text(encoding="utf-8"),
    )
    assert len(dev) == 1, dev
    assert action == dev, (action, dev)
