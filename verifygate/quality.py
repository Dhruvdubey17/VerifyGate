"""Answer quality on MMLU. Takes multiple-choice questions and a way to ask each client; gives back
every reply, the letter read from it, and each client's accuracy."""

import re

# "B", "B.", "(B)" and "The answer is B". A lowercase letter is refused, since "a" is also a word.
LETTER = re.compile(r"(?i:the answer is:?\s*)?\(?([ABCD])\)?\.?")


def parse_letter(reply: str) -> str | None:
    match = LETTER.fullmatch(reply.strip())
    return match.group(1) if match else None
