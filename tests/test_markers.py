"""Tests that need Docker, Gramine, the model or the internet stay out of a plain run."""

from pathlib import Path

import pytest

PYPROJECT = Path(__file__).parent.parent / "pyproject.toml"


@pytest.mark.parametrize("marker", ["docker", "gramine", "model", "network"])
def test_a_test_with_an_opt_in_marker_is_left_out_of_a_plain_run(
    pytester: pytest.Pytester, marker: str
) -> None:
    pytester.makepyprojecttoml(PYPROJECT.read_text())
    pytester.makepyfile(
        f"""
        import pytest

        @pytest.mark.{marker}
        def test_needs_the_real_thing():
            pass

        def test_plain():
            pass
        """
    )
    pytester.runpytest().assert_outcomes(passed=1, deselected=1)
