"""Every number in the README's Results section appears in a file under results/."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
# A number on its own: not part of a hash, a name like S4 or p50, or a version like v0.1.0.
NUMBER = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?!\w|\.\d)")


def test_every_number_in_the_readme_results_is_in_a_results_file() -> None:
    readme = (ROOT / "README.md").read_text()
    assert "\n## Results\n" in readme, "the README has no Results section"
    section = readme.split("\n## Results\n")[1].split("\n## ")[0]
    measured = [
        n for file in (ROOT / "results").glob("*.json") for n in NUMBER.findall(file.read_text())
    ]
    # A decimal may be rounded from a measured decimal; a whole number must be one exactly.
    invented = [
        n
        for n in NUMBER.findall(section)
        if not any(
            ("." in n) == ("." in m) and f"{float(m):.{len(n.partition('.')[2])}f}" == n
            for m in measured
        )
    ]
    assert section.strip()
    assert invented == []
