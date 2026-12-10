"""Added latency: percentiles, and pairs of requests that take turns going first."""

from collections.abc import Callable

import httpx
import pytest

from tests.test_image import REPO
from verifygate import cli
from verifygate.latency import paired, percentiles, summary, time_request


def test_percentiles_on_a_known_list() -> None:
    assert percentiles([50, 10, 40, 20, 30]) == {"p50": 30, "p95": pytest.approx(48)}
    assert percentiles(list(range(1, 101))) == {"p50": 50.5, "p95": pytest.approx(95.05)}


def test_paired_differences_pair_each_clients_nth_request_whichever_went_first() -> None:
    calls: list[str] = []

    def timer(client: str, times: list[float]) -> Callable[[], float]:
        def time_one() -> float:
            calls.append(client)
            return times.pop(0)

        return time_one

    pairs = paired(
        4,
        {
            "gated": timer("gated", [11, 25, 32, 47]),
            "standard": timer("standard", [10, 20, 30, 40]),
        },
    )

    assert calls == ["gated", "standard", "standard", "gated"] * 2
    assert pairs == [
        {"gated": 11, "standard": 10},
        {"gated": 25, "standard": 20},
        {"gated": 32, "standard": 30},
        {"gated": 47, "standard": 40},
    ]
    assert summary(pairs)["added_ms_median"] == 3.5
    assert summary(pairs)["count"] == 4


def streaming_server(*chunks: str) -> httpx.Client:
    body = "".join(f"data: {chunk}\n\n" for chunk in chunks)
    reply = httpx.Response(200, text=body, headers={"content-type": "text/event-stream"})
    return httpx.Client(transport=httpx.MockTransport(lambda _: reply), base_url="http://test")


def test_a_streamed_answer_is_timed_and_a_stream_without_a_token_is_refused() -> None:
    role = '{"choices": [{"delta": {"role": "assistant", "content": null}}]}'
    red = '{"choices": [{"delta": {"content": "Red"}}]}'

    assert time_request(streaming_server(role, red, "[DONE]"), stream=True) >= 0
    with pytest.raises(ValueError, match="the streamed answer carried no token"):
        time_request(streaming_server(role, "[DONE]"), stream=True)


@pytest.mark.docker
@pytest.mark.model
def test_bench_latency_times_the_dev_server_directly_and_through_the_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for count in ("WARM_UP", "LATENCY_COUNT", "STREAM_COUNT"):
        monkeypatch.setattr(cli, count, 2)
    monkeypatch.chdir(REPO)

    results = cli.bench_latency(REPO, cli.run_command)

    assert results["mode"] == "dev"
    assert results["non_streaming"]["count"] == 2
    assert len(results["time_to_first_token"]["pairs"]) == 2
    assert results["first_gated_request"]["ms"] > 0
