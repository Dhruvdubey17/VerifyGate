"""Canaries: prompts with planted fake secrets, the same for the same seed."""

from verifygate.canaries import make_canaries


def test_canaries_are_the_same_for_the_same_seed() -> None:
    assert make_canaries(7, 20) == make_canaries(7, 20)
    assert make_canaries(7, 20) != make_canaries(8, 20)


def test_every_ssn_has_an_area_from_900_to_999_which_is_never_issued() -> None:
    for canary in make_canaries(0, 100):
        area, group, serial = canary.ssn.split("-")
        assert 900 <= int(area) <= 999
        assert len(group) == 2
        assert len(serial) == 4


def test_markers_are_unique_and_sixteen_characters_long() -> None:
    markers = [canary.marker for canary in make_canaries(0, 100)]

    assert len(set(markers)) == 100
    assert all(len(marker) == 16 for marker in markers)


def test_each_prompt_carries_its_planted_secrets() -> None:
    for canary in make_canaries(0, 100):
        for secret in (canary.name, canary.ssn, canary.email, canary.marker):
            assert secret in canary.prompt
        assert canary.email.endswith("@example.com")
