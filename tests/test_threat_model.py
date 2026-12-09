"""Every threat in THREAT_MODEL.md names at least one test, and every named test exists."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
# A reference is `<test file>: <test name>`, for example `tests/test_measure.py: test_...`.
REFERENCE = re.compile(r"`((?:gateway/test|tests)/[\w.]+\.(?:py|ts)): ([^`]+)`")
# The first argument of test("...") or test(`...`) in a gateway test file.
TS_TEST = re.compile(r"""test\(\s*(["`])(.+?)\1""")
# A ${...} in an escaped template, which stands for a case label from a list in the same file.
TEMPLATE_PART = re.compile(r"\\\$\\\{\w+\\\}")


def test_every_threat_names_a_test_that_exists() -> None:
    lines = (ROOT / "THREAT_MODEL.md").read_text().splitlines()
    rows = [line for line in lines if line.startswith("| ") and not line.startswith("| Threat ")]
    assert rows, "THREAT_MODEL.md has no threat table"
    missing = []
    for row in rows:
        references = REFERENCE.findall(row)
        assert references, f"this threat names no test: {row}"
        for path, name in references:
            file = ROOT / path
            source = file.read_text() if file.exists() else ""
            if path.endswith(".py"):
                found = f"def {name}(" in source
            else:
                patterns = [
                    TEMPLATE_PART.sub("(.+)", re.escape(t)) for _, t in TS_TEST.findall(source)
                ]
                matches = [m for p in patterns if (m := re.fullmatch(p, name))]
                found = any(all(f'"{label}"' in source for label in m.groups()) for m in matches)
            if not found:
                missing.append(f"{path}: {name}")
    assert missing == []
