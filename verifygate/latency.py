"""Added latency. Takes a way to time one request for each client; gives back the timings in pairs,
each client's p50 and p95, and the median of the paired differences."""

import json
import statistics
import time
from collections.abc import Callable

import httpx

PROMPT = "Name three primary colors."


def time_request(client: httpx.Client, stream: bool) -> float:
    # Milliseconds to the whole answer, or to the first token when streaming. The answer is always
    # read to the end, so the connection stays open for the next request.
    request = {
        "messages": [{"role": "user", "content": PROMPT}],
        "max_tokens": 32,
        "temperature": 0,
        "stream": stream,
    }
    start = time.perf_counter()
    first_token = None
    with client.stream("POST", "/v1/chat/completions", json=request) as reply:
        reply.raise_for_status()
        for line in reply.iter_lines():
            if first_token is None and stream and line.startswith("data: {"):
                choices = json.loads(line.removeprefix("data: "))["choices"]
                if any(choice["delta"].get("content") for choice in choices):
                    first_token = time.perf_counter()
    end = time.perf_counter()
    if stream and first_token is None:
        raise ValueError("the streamed answer carried no token")
    return ((first_token if stream else end) - start) * 1000


def paired(count: int, time_one: dict[str, Callable[[], float]]) -> list[dict[str, float]]:
    # The two clients take turns going first, so neither always meets a server that just finished.
    first, second = time_one
    pairs = []
    for number in range(count):
        order = (first, second) if number % 2 == 0 else (second, first)
        pairs.append({client: time_one[client]() for client in order})
    return pairs


def percentiles(ms: list[float]) -> dict[str, float]:
    cuts = statistics.quantiles(ms, n=100, method="inclusive")
    return {"p50": cuts[49], "p95": cuts[94]}


def summary(pairs: list[dict[str, float]]) -> dict:
    gated = [pair["gated"] for pair in pairs]
    standard = [pair["standard"] for pair in pairs]
    return {
        "count": len(pairs),
        "gated_ms": percentiles(gated),
        "standard_ms": percentiles(standard),
        "added_ms_median": statistics.median(g - s for g, s in zip(gated, standard, strict=True)),
    }
