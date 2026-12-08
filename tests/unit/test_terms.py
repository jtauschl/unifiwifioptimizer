"""One term per concept, in the vendor's nomenclature and US spelling, on every surface a person or a script reads.

The table below is the whole rule: a retired form, what replaces it, and where the retired form is still the right word
(a file that quotes the vendor, a configuration key that keeps its name). Four scans apply it: every string constant of
`src/` (class), the names of the JSON document (schema), the shipped resources and Markdown (documents), and the text
the tool prints (instances).
"""

import ast
import dataclasses
import enum
import re
import typing
from collections.abc import Iterator
from pathlib import Path

import pytest

from unifiwifioptimizer.cli.main import build_parser
from unifiwifioptimizer.domain.report import SiteReport

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "unifiwifioptimizer"
LETTERS = r"(?<![A-Za-z]){}(?![A-Za-z])"


@dataclasses.dataclass(frozen=True)
class Retired:
    name: str
    pattern: re.Pattern[str]
    canonical: str


def retired(name: str, regex: str, canonical: str, flags: int = 0) -> Retired:
    return Retired(name, re.compile(regex, flags), canonical)


# The -ise rule flags every word of the shape `<letters>is<suffix>`, the form of an -ize word in British spelling. It
# models that shape and nothing else: it does not know a word, so a US word that has the shape is listed here by its
# stem, and takes the same suffixes as the rule, so every inflection of it is exempt at once. A US word of the shape
# that is not listed is flagged on the day it first appears, and its stem is added then.
ISE_SUFFIX = r"(?:e[sd]?|ing|ation(?:al(?:ly)?)?|er|able|ability)s?"
US_ISE_STEMS = (
    r"(?:[a-z]*rais|aris|advis|advertis|exercis|revis|devis|supervis|improvis|compris|compromis|promis|surpris"
    r"|enterpris|nois|precis|concis|premis|expertis|disguis|merchandis|franchis|paradis|despis|treatis|demis"
    r"|cruis|pois|bruis|guis|excis)"
)
US_ISE_WORDS = rf"(?:[a-z]*wise|{US_ISE_STEMS}{ISE_SUFFIX})"

OFFSET = "offset (the receiver difference or the 2.4 GHz loss)"

TERMS = (
    retired("neighbour", r"neighbour", "neighbor (UniFi UI, config key `neighbors`)", re.I),
    retired("Roaming Assistant", r"Roaming Assistant", "Handoff Suggestions (802.11v)", re.I),
    retired(
        "British spelling",
        LETTERS.format(
            r"(?:analys(?:e|ed|ing)|modell(?:ed|ing)|behaviour|colour\w*|centre\w*|honour\w*|labelled|defence|anti-?clockwise)"
        ),
        "US spelling",
        re.I,
    ),
    retired(
        "British -ise spelling",
        rf"(?<![A-Za-z])(?!{US_ISE_WORDS}(?![A-Za-z]))[a-z]{{2,}}is{ISE_SUFFIX}(?![A-Za-z])",
        "-ize, -izing, -ization, -izer",
        re.I,
    ),
    retired(
        OFFSET,
        r"(?<![A-Za-z])(?<!roam_)(?<!rssi_)offset(?![A-Za-z])",
        "receiver diff / 2.4 GHz extra loss; `offset` names only the configured shift",
    ),
    retired("`n=` as a reading count", r"(?<![\w.])n=", "N readings; the exponent prints `n = `"),
    retired(
        "range with `..`", r"(?<=[\d}])\.\.(?=$|[-\d{])|(?<=\s)\.\.(?=\s)", "`A to B unit` through `domain.ranges`"
    ),
    retired("spaced `--`", r" -- ", "an em dash"),
    retired("passes as an AP-scan count", r"passes successful", "AP scans (N access points, M passes each)"),
)

SPELLING_TERMS = tuple(term for term in TERMS if "spelling" in term.name or term.name == "neighbour")

# (path relative to ROOT, form name) -> why the retired form is the right word there
EXCEPTIONS: dict[tuple[str, str], str] = {
    ("src/unifiwifioptimizer/resources/profiles.yaml", "Roaming Assistant"): "quotes the vendor's own setting name",
    ("README.md", "Roaming Assistant"): "the former name, stated once, so a reader of the controller finds the setting",
    ("src/unifiwifioptimizer/rf/roaming.py", OFFSET): "the attribute name of the configured roaming shift",
}


def hits(text: str) -> Iterator[tuple[str, str]]:
    for term in TERMS:
        for match in term.pattern.finditer(text):
            yield term.name, text[max(0, match.start() - 30) : match.end() + 30]


def folded(node: ast.AST) -> str | None:
    """The text a node assembles when that can be read from the source: a constant, an f-string with `{}` for each
    value, a sum of such."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = [folded(part) if isinstance(part, ast.Constant) else "{}" for part in node.values]
        return "".join(part or "" for part in parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = folded(node.left), folded(node.right)
        return left + right if left is not None and right is not None else None
    return None


def constants(path: Path) -> Iterator[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                docstrings.add(id(first.value))
    for node in ast.walk(tree):
        if id(node) in docstrings or not isinstance(node, ast.Constant | ast.JoinedStr | ast.BinOp):
            continue
        value = folded(node)
        if value is not None:
            yield node.lineno, value


def relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def test_no_string_constant_of_the_source_carries_a_retired_term() -> None:
    found: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        rel = relative(path)
        for line, value in constants(path):
            for name, context in hits(value):
                if (rel, name) not in EXCEPTIONS:
                    found.append(f"{rel}:{line}: {name}: {context!r}")
    assert not found, "\n" + "\n".join(found)


def test_no_comment_or_docstring_of_the_source_or_the_tests_carries_a_retired_spelling() -> None:
    """A developer reads these, and a word copied from one into a message brings the old spelling back. This module
    spells the retired forms out, so it is the one file left out."""
    found: list[str] = []
    for path in sorted((*SRC.rglob("*.py"), *(ROOT / "tests").rglob("*.py"))):
        if path == Path(__file__):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for term in SPELLING_TERMS:
                if term.pattern.search(line):
                    found.append(f"{relative(path)}:{number}: {term.name}: {line.strip()[:80]!r}")
    assert not found, "\n" + "\n".join(found)


def flagged(word: str) -> bool:
    return any(True for _ in hits(f"a {word} here"))


@pytest.mark.parametrize(
    "word",
    [
        "randomise",
        "symmetrised",
        "capitalising",
        "anonymisation",
        "pluralises",
        "colorised",
        "sanitiser",
        "optimise",
        "organisational",
        "recognisable",
        "anticlockwise",
        "anti-clockwise",
    ],
)
def test_a_british_spelling_is_found(word: str) -> None:
    assert flagged(word)


@pytest.mark.parametrize(
    "word",
    [
        "optimistic",
        "raise",
        "raised",
        "raising",
        "noise",
        "otherwise",
        "enterprise",
        "enterprising",
        "advised",
        "adviser",
        "advisable",
        "advertiser",
        "pairwise",
        "bitwise",
        "unwise",
        "counterclockwise",
        "clockwise",
        "comprise",
        "exercisable",
        "franchise",
        "improvise",
        "improvisation",
        "paradise",
        "cruiser",
        "bruise",
        "guise",
        "excise",
    ],
)
def test_a_word_that_has_the_shape_in_us_spelling_too_is_not_found(word: str) -> None:
    assert not flagged(word)


def schema_names() -> set[str]:
    """Every field name of a dataclass and every value of an enum reachable from the report: the keys and codes of
    the JSON document, which are names in the source and not string constants."""
    seen: set[type] = set()
    names: set[str] = set()

    def visit(tp: object) -> None:
        for arg in typing.get_args(tp):
            visit(arg)
        if not isinstance(tp, type) or tp in seen:
            return
        seen.add(tp)
        if issubclass(tp, enum.Enum):
            names.update(str(member.value) for member in tp)
        elif dataclasses.is_dataclass(tp):
            for field in dataclasses.fields(tp):
                names.add(field.name)
            for hint in typing.get_type_hints(tp).values():
                visit(hint)

    visit(SiteReport)
    return names


def test_the_json_keys_and_codes_carry_no_retired_term() -> None:
    names = schema_names()
    assert "sites" not in names and "aps" in names, "the walk did not reach the report"
    found = [f"{name}: {term}" for name in sorted(names) for term, _ in hits(name)]
    assert not found, "\n" + "\n".join(found)


def read_documents() -> Iterator[tuple[str, str]]:
    for path in (
        ROOT / "README.md",
        ROOT / "SECURITY.md",
        ROOT / "CONTRIBUTING.md",
        *sorted((ROOT / "docs").glob("*.md")),
    ):
        yield relative(path), path.read_text(encoding="utf-8")
    yield "config.example.yaml", (ROOT / "config.example.yaml").read_text(encoding="utf-8")
    yield (
        "src/unifiwifioptimizer/adapters/ssh/remote_scan.sh",
        (SRC / "adapters" / "ssh" / "remote_scan.sh").read_text(encoding="utf-8"),
    )
    yield (
        "src/unifiwifioptimizer/resources/profiles.yaml",
        (SRC / "resources" / "profiles.yaml").read_text(encoding="utf-8"),
    )
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    current = changelog.split("\n## [", 2)
    yield "CHANGELOG.md (0.5.0)", current[1] if len(current) > 2 else changelog


def test_the_shipped_documents_carry_no_retired_term_except_where_it_is_the_right_word() -> None:
    found: list[str] = []
    for rel, text in read_documents():
        for name, context in hits(text):
            if (rel, name) in EXCEPTIONS:
                continue
            found.append(f"{rel}: {name}: {context!r}")
    assert not found, "\n" + "\n".join(found)


def test_the_former_name_of_the_setting_is_stated_once_in_the_readme() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(re.findall("Roaming Assistant", readme)) == 1


def printed_surfaces() -> Iterator[tuple[str, str]]:
    for path in sorted((ROOT / "tests" / "fixtures" / "golden").iterdir()):
        yield path.name, path.read_text(encoding="utf-8")
    parser = build_parser()
    yield "--help", parser.format_help()
    for action in parser._actions:
        for name, sub in (getattr(action, "choices", None) or {}).items():
            if hasattr(sub, "format_help"):
                yield f"{name} --help", sub.format_help()


@pytest.mark.parametrize(("surface", "text"), list(printed_surfaces()))
def test_no_printed_surface_carries_a_retired_term(surface: str, text: str) -> None:
    found = [f"{name}: {context!r}" for name, context in hits(text)]
    assert not found, surface + "\n" + "\n".join(found)
