"""Answer quality: reading the letter out of a reply."""

import pytest

from verifygate.quality import parse_letter


@pytest.mark.parametrize("reply", ["B", "B.", "(B)", "The answer is B", " the answer is (B).\n"])
def test_the_letter_parser_reads_a_plain_letter_and_the_usual_ways_of_writing_one(
    reply: str,
) -> None:
    assert parse_letter(reply) == "B"


@pytest.mark.parametrize("reply", ["maybe", "", "E", "A or B", "b"])
def test_the_letter_parser_refuses_a_reply_that_is_not_one_letter(reply: str) -> None:
    assert parse_letter(reply) is None
