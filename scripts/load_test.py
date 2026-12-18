"""Lightweight concurrent load-test script to demonstrate ALB load balancing,
ElastiCache hit speedup, and CloudWatch dashboard metrics.

Usage:
    python scripts/load_test.py --url http://localhost:8000 --requests 40 --concurrency 5
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

SAMPLE_EMAIL = (
    Path(__file__).resolve().parent.parent / "app" / "samples" / "phishing_plain.txt"
).read_text(encoding="utf-8")


def _send_one(url: str, unique: bool, idx: int) -> dict:
    body_text = SAMPLE_EMAIL if not unique else f"{SAMPLE_EMAIL}\nRef-ID: {idx}"
    payload = json.dumps({"raw_text": body_text, "source": "load_test"}).encode("utf-8")
    req = urllib.request.Request(
        f"{url.rstrip('/')}/api/scan",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return {
            "status": resp.status,
            "served_by": data.get("served_by", "unknown"),
            "cache_hit": data.get("cache_hit", False),
            "elapsed_ms": elapsed_ms,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a quick load test against the Phishing Detector.")
    parser.add_argument("--url", default="http://localhost:8000", help="Target base URL (localhost or ALB URL)")
    parser.add_argument("--requests", type=int, default=30, help="Total number of requests")
    parser.add_argument("--concurrency", type=int, default=5, help="Concurrent worker threads")
    parser.add_argument("--unique", action="store_true", help="Make each email unique (forces cache misses)")
    args = parser.parse_args()

    print(f"Sending {args.requests} requests to {args.url} (concurrency={args.concurrency})...")
    results: list[dict] = []
    errors = 0
    started = time.perf_counter()

    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [pool.submit(_send_one, args.url, args.unique, i) for i in range(args.requests)]
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:
                errors += 1
                print(f"  Request failed: {exc}")

    total_s = time.perf_counter() - started
    nodes = Counter(r["served_by"] for r in results)
    cache_hits = sum(1 for r in results if r["cache_hit"])
    latencies = [r["elapsed_ms"] for r in results]

    print("\n--- Load Test Summary ---")
    print(f"Completed : {len(results)}/{args.requests} (errors: {errors}) in {total_s:.2f}s")
    if latencies:
        print(f"Avg / P95 : {statistics.mean(latencies):.2f} ms / {sorted(latencies)[int(len(latencies)*0.95)-1]:.2f} ms")
    print(f"Cache Hits: {cache_hits}/{len(results)}")
    print("Nodes Served:")
    for node, count in nodes.most_common():
        print(f"  - {node}: {count} requests")


if __name__ == "__main__":
    main()
