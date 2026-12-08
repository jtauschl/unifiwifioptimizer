"""The legend explains every glyph the renderers print, and every glyph a renderer prints comes from a mapping."""

import ast
import unicodedata
from dataclasses import replace
from pathlib import Path

from tests.unit.analysis.builders import golden_input
from tests.unit.printed import PLAIN_STEPS
from unifiwifioptimizer.analysis.site_analyzer import analyze_site
from unifiwifioptimizer.report import text
from unifiwifioptimizer.report.text import (
    GLOSSARY,
    KIND_MARK,
    MARK_MEANING,
    MARKER_GLYPH,
    NEIGHBOR_MARK_MEANING,
    SEVERITY_MARK,
    SOURCE_MARK,
    STATUS_MARK,
    render_overview,
    render_report,
)

REPORT = analyze_site(golden_input())
LEGEND_LINE_CELLS = 80
REPORT_LINE_CELLS = 100
MAPPING_NAMES = frozenset(
    {
        "STATUS_MARK",
        "SEVERITY_MARK",
        "KIND_MARK",
        "MARKER_GLYPH",
        "SOURCE_MARK",
        "MARK_MEANING",
        "NEIGHBOR_MARK_MEANING",
    }
)
GLYPHS = frozenset(
    glyph
    for mapping in (STATUS_MARK, SEVERITY_MARK, KIND_MARK, MARKER_GLYPH, SOURCE_MARK)
    for glyph in mapping.values()
)


def cells(line: str) -> int:
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in line)


def legend_lines(output: str) -> list[str]:
    lines = output.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("  Marks:"))
    return lines[start:]


def test_every_glyph_of_the_row_mappings_has_a_meaning_and_every_meaning_a_glyph() -> None:
    printed = {*STATUS_MARK.values(), *SEVERITY_MARK.values(), *KIND_MARK.values()}
    assert printed == set(MARK_MEANING)


def test_every_glyph_of_the_neighbor_table_has_a_meaning_and_every_meaning_a_glyph() -> None:
    printed = {*MARKER_GLYPH.values(), *SOURCE_MARK.values()}
    assert printed == set(NEIGHBOR_MARK_MEANING)


def test_the_default_report_ends_with_the_marks_and_the_terms() -> None:
    lines = legend_lines(render_overview(REPORT, steps=PLAIN_STEPS))
    joined = " ".join(" ".join(lines).split())
    for mark, meaning in MARK_MEANING.items():
        assert f"{meaning} {mark}" in joined
    for short, long in GLOSSARY.items():
        assert f"{short} {long}" in joined
    assert "Neighbor table:" not in joined


def test_the_details_report_adds_the_neighbor_table_marks() -> None:
    joined = " ".join(" ".join(legend_lines(render_report(REPORT, steps=PLAIN_STEPS))).split())
    assert "Neighbor table:" in joined
    for mark, meaning in NEIGHBOR_MARK_MEANING.items():
        assert f"{meaning} {mark}" in joined


def test_every_legend_line_fits_80_terminal_cells() -> None:
    for output in (render_overview(REPORT, steps=PLAIN_STEPS), render_report(REPORT, steps=PLAIN_STEPS)):
        for line in legend_lines(output):
            assert cells(line) <= LEGEND_LINE_CELLS, line


def test_no_report_line_is_wider_than_100_terminal_cells() -> None:
    for output in (render_overview(REPORT, steps=PLAIN_STEPS), render_report(REPORT, steps=PLAIN_STEPS)):
        for line in output.splitlines():
            assert cells(line) <= REPORT_LINE_CELLS, line


def test_the_header_stays_within_100_terminal_cells_for_a_wide_site_name() -> None:
    wide = replace(REPORT, site_name="漢" * 24)
    for output in (render_overview(wide, steps=PLAIN_STEPS), render_report(wide, steps=PLAIN_STEPS)):
        header = output.splitlines()[:5]
        assert any("Report" in line for line in header)
        assert all(cells(line) <= REPORT_LINE_CELLS for line in header), header


def test_a_glyph_is_never_a_literal_in_a_row_of_the_renderer() -> None:
    """A glyph a row prints is looked up in a mapping, so the legend that derives from the mappings cannot miss it."""
    path = Path(text.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip: set[int] = set()
    for statement in tree.body:
        if isinstance(statement, ast.AnnAssign) and getattr(statement.target, "id", "") in MAPPING_NAMES:
            skip.update(id(child) for child in ast.walk(statement))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        ):
            skip.add(id(node.body[0].value))
    literal = [
        f"line {node.lineno}: {node.value!r}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in skip
        and (
            (len(node.value.strip()) == 1 and node.value.strip() in GLYPHS)
            or any(node.value.strip().startswith(f"{glyph} ") for glyph in GLYPHS)
        )
    ]
    assert not literal, "\n" + "\n".join(literal)
