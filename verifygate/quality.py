"""Answer quality on MMLU. Takes multiple-choice questions and a way to ask each client; gives back
every reply, the letter read from it, and each client's accuracy."""

import hashlib
import json
import random
import re
from collections.abc import Callable

import httpx

MMLU = {
    "dataset": "cais/mmlu",
    "config": "all",
    "split": "test",
    "revision": "c30699e8356da336a370243923dbaf21066bb9fe",
    "license": "MIT",
}
HUB_URL = "https://huggingface.co/api/datasets/cais/mmlu"
ROWS_URL = "https://datasets-server.huggingface.co/rows?dataset=cais/mmlu&config=all&split=test"
PROMPT = "Answer with the letter of the correct choice only."
LETTER_REQUEST = {"max_tokens": 4, "temperature": 0, "seed": 0}

# "B", "B.", "(B)", "The answer is B", and "B. 4", which is how the model writes it. A letter
# must end the reply or be followed by ".", ")" or ":", so "A lot" is refused, as is lowercase "a".
LETTER = re.compile(r"(?i:the answer is:?\s*)?\(?([ABCD])(?:[.):]|\Z)")


def parse_letter(reply: str) -> str | None:
    match = LETTER.match(reply.strip())
    return match.group(1) if match else None


def fetch_questions(seed: int, count: int, get_json: Callable[[str], dict]) -> dict:
    # The rows API serves the dataset's current revision, so refuse if it moved past the pinned one.
    revision = get_json(HUB_URL)["sha"]
    if revision != MMLU["revision"]:
        raise ValueError(f"cais/mmlu is at revision {revision}, not the pinned {MMLU['revision']}")
    total = get_json(f"{ROWS_URL}&offset=0&length=1")["num_rows_total"]
    rows = []
    sample = random.Random(seed).sample(range(total), count)  # noqa: S311 (must repeat for a seed)
    # 100 rows per request, the most the API gives, since it rate-limits a request per row.
    pages: dict[int, list[dict]] = {}
    for offset in sorted(sample):
        page = offset - offset % 100
        if page not in pages:
            pages[page] = get_json(f"{ROWS_URL}&offset={page}&length=100")["rows"]
        row = pages[page][offset - page]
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


def quality(rows: list[dict], ask: dict[str, Callable[[str], str]]) -> dict:
    # ask maps each client's name to a function that sends one prompt and gives back the reply.
    answers = []
    for row in rows:
        lines = [PROMPT, "", row["question"]]
        lines += [
            f"{letter}. {choice}" for letter, choice in zip("ABCD", row["choices"], strict=True)
        ]
        prompt = "\n".join([*lines, "Answer:"])
        answer = {"row_idx": row["row_idx"], "subject": row["subject"]}
        answer["expected"] = "ABCD"[row["answer"]]
        for client, send in ask.items():
            reply = send(prompt)
            answer[client] = {"reply": reply, "letter": parse_letter(reply)}
        answers.append(answer)
    clients = {}
    for client in ask:
        correct = sum(answer[client]["letter"] == answer["expected"] for answer in answers)
        unparsed = sum(answer[client]["letter"] is None for answer in answers)
        clients[client] = {
            "correct": correct,
            "unparsed": unparsed,
            "accuracy": correct / len(answers),
        }
    first, second = ask
    identical = sum(answer[first]["reply"] == answer[second]["reply"] for answer in answers)
    return {"clients": clients, "identical_replies": identical, "answers": answers}


def ask_letter(client: httpx.Client, prompt: str) -> str:
    request = {"messages": [{"role": "user", "content": prompt}], **LETTER_REQUEST}
    reply = client.post("/v1/chat/completions", json=request)
    reply.raise_for_status()
    return reply.json()["choices"][0]["message"]["content"]
