"""Answer quality on MMLU. Takes multiple-choice questions and a way to ask each client; gives back
every reply, the letter read from it, and each client's accuracy."""

import hashlib
import json
import random
import re
from collections.abc import Callable

MMLU = {
    "dataset": "cais/mmlu",
    "config": "all",
    "split": "test",
    "revision": "c30699e8356da336a370243923dbaf21066bb9fe",
    "license": "MIT",
}
HUB_URL = "https://huggingface.co/api/datasets/cais/mmlu"
ROWS_URL = "https://datasets-server.huggingface.co/rows?dataset=cais/mmlu&config=all&split=test"

# "B", "B.", "(B)" and "The answer is B". A lowercase letter is refused, since "a" is also a word.
LETTER = re.compile(r"(?i:the answer is:?\s*)?\(?([ABCD])\)?\.?")


def parse_letter(reply: str) -> str | None:
    match = LETTER.fullmatch(reply.strip())
    return match.group(1) if match else None


def fetch_questions(seed: int, count: int, get_json: Callable[[str], dict]) -> dict:
    # The rows API serves the dataset's current revision, so refuse if it moved past the pinned one.
    revision = get_json(HUB_URL)["sha"]
    if revision != MMLU["revision"]:
        raise ValueError(f"cais/mmlu is at revision {revision}, not the pinned {MMLU['revision']}")
    total = get_json(f"{ROWS_URL}&offset=0&length=1")["num_rows_total"]
    rows = []
    sample = random.Random(seed).sample(range(total), count)  # noqa: S311 (must repeat for a seed)
    for offset in sorted(sample):
        (row,) = get_json(f"{ROWS_URL}&offset={offset}&length=1")["rows"]
        if row["row_idx"] != offset:
            raise ValueError(f"asked cais/mmlu for row {offset} and got row {row['row_idx']}")
        rows.append({"row_idx": offset, **row["row"]})
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    return MMLU | {
        "rows_total": total,
        "seed": seed,
        "count": count,
        "sha256": digest,
        "rows": rows,
    }
