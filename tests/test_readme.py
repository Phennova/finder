from pathlib import Path

from finder.modules.username import SITES

_README = Path(__file__).resolve().parent.parent / "README.md"


def test_readme_site_count_matches_sites():
    text = _README.read_text()
    assert f"{len(SITES)} social/code/media sites" in text, (
        f"README must state the real site count "
        f"({len(SITES)} social/code/media sites)"
    )


def test_readme_does_not_misdescribe_depth():
    text = _README.read_text()
    assert "Depth = which boxes you tick" not in text
