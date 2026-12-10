"""Answer quality: sampling the MMLU questions and reading the letter out of a reply."""

import random
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.test_image import REPO
from verifygate import cli
from verifygate.quality import MMLU, fetch_questions, parse_letter, quality


@pytest.mark.parametrize(
    "reply", ["B", "B.", "(B)", "The answer is B", " the answer is (B).\n", "B. 4", "B) 4"]
)
def test_the_letter_parser_reads_a_plain_letter_and_the_usual_ways_of_writing_one(
    reply: str,
) -> None:
    assert parse_letter(reply) == "B"


@pytest.mark.parametrize("reply", ["maybe", "", "E", "A or B", "b", "A lot", "B 4"])
def test_the_letter_parser_refuses_a_reply_that_is_not_one_letter(reply: str) -> None:
    assert parse_letter(reply) is None


def fake_hub(revision: str, total: int = 50) -> Callable[[str], dict]:
    def get_json(url: str) -> dict:
        if url.startswith("https://huggingface.co/api/datasets/cais/mmlu"):
            return {"sha": revision}
        query = parse_qs(urlsplit(url).query)
        offset, length = int(query["offset"][0]), int(query["length"][0])
        rows = [
            {"row_idx": n, "row": {"question": f"q{n}?", "subject": "s", "choices": list("wxyz"),
                                   "answer": n % 4}}
            for n in range(offset, min(offset + length, total))
        ]  # fmt: skip
        return {"rows": rows, "num_rows_total": total}

    return get_json


def test_the_sampled_questions_are_the_rows_at_offsets_drawn_from_the_seed() -> None:
    questions = fetch_questions(0, 5, fake_hub(MMLU["revision"]))

    offsets = [row["row_idx"] for row in questions["rows"]]
    assert offsets == sorted(random.Random(0).sample(range(50), 5))  # noqa: S311
    assert [row["question"] for row in questions["rows"]] == [f"q{n}?" for n in offsets]
    assert questions["revision"] == MMLU["revision"]
    assert questions == fetch_questions(0, 5, fake_hub(MMLU["revision"]))


def test_questions_from_a_dataset_revision_other_than_the_pinned_one_are_refused() -> None:
    with pytest.raises(ValueError, match="cais/mmlu is at revision 1234, not the pinned c30699e8"):
        fetch_questions(0, 5, fake_hub("1234"))


def test_quality_scores_each_client_and_counts_the_replies_that_are_identical() -> None:
    rows = fetch_questions(0, 4, fake_hub(MMLU["revision"]))["rows"]
    right = {row["question"]: "ABCD"[row["answer"]] for row in rows}
    sent: list[str] = []

    def gated(prompt: str) -> str:
        sent.append(prompt)
        return next(f"{letter}." for question, letter in right.items() if question in prompt)

    def standard(prompt: str) -> str:
        return "maybe" if rows[0]["question"] in prompt else gated(prompt)

    result = quality(rows, {"gated": gated, "standard": standard})

    assert result["clients"] == {
        "gated": {"correct": 4, "unparsed": 0, "accuracy": 1.0},
        "standard": {"correct": 3, "unparsed": 1, "accuracy": 0.75},
    }
    assert result["identical_replies"] == 3
    assert result["answers"][0]["standard"] == {"reply": "maybe", "letter": None}
    assert "A. w\nB. x\nC. y\nD. z" in sent[0]


@pytest.mark.docker
@pytest.mark.model
def test_bench_quality_asks_the_dev_server_directly_and_through_the_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(REPO)
    rows = [
        {"row_idx": 0, "subject": "geography", "question": "What is the capital of France?",
         "choices": ["Berlin", "Madrid", "Paris", "Rome"], "answer": 2},
        {"row_idx": 1, "subject": "arithmetic", "question": "What is 2 + 2?",
         "choices": ["3", "4", "5", "22"], "answer": 1},
    ]  # fmt: skip

    results = cli.bench_quality(REPO, cli.run_command, {"sha256": "test", "rows": rows})

    assert results["mode"] == "dev"
    assert results["clients"]["gated"]["accuracy"] == results["clients"]["standard"]["accuracy"]
    assert [answer["gated"]["letter"] for answer in results["answers"]] == ["C", "B"]


def test_the_questions_are_fetched_a_page_of_100_rows_at_a_time() -> None:
    urls: list[str] = []
    hub = fake_hub(MMLU["revision"], total=1000)

    questions = fetch_questions(0, 20, lambda url: urls.append(url) or hub(url))

    pages = {row["row_idx"] // 100 for row in questions["rows"]}
    assert len(urls) == 2 + len(pages)
    assert all(url.endswith("&length=100") for url in urls[2:])
