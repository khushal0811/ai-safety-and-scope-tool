"""The daily benchmark quota must hold under parallel requests."""

import asyncio

import pytest
from fastapi import HTTPException

import app.api.routes_benchmark as routes
from app.config import settings


@pytest.mark.asyncio
async def test_parallel_requests_cannot_all_pass_the_quota(monkeypatch):
    monkeypatch.setattr(settings, "BENCHMARK_MAX_RUNS_PER_USER_PER_DAY", 3)
    monkeypatch.setattr(routes, "count_benchmark_runs_since", lambda *_: 2)  # one run left
    routes._inflight_runs.clear()

    results = await asyncio.gather(
        *[routes._reserve_benchmark_slot("user-a") for _ in range(5)],
        return_exceptions=True,
    )

    passed = [r for r in results if not isinstance(r, Exception)]
    refused = [r for r in results if isinstance(r, HTTPException) and r.status_code == 429]
    assert len(passed) == 1
    assert len(refused) == 4
    routes._inflight_runs.clear()


@pytest.mark.asyncio
async def test_releasing_a_slot_frees_the_quota(monkeypatch):
    monkeypatch.setattr(settings, "BENCHMARK_MAX_RUNS_PER_USER_PER_DAY", 1)
    monkeypatch.setattr(routes, "count_benchmark_runs_since", lambda *_: 0)
    routes._inflight_runs.clear()

    await routes._reserve_benchmark_slot("user-b")
    with pytest.raises(HTTPException):
        await routes._reserve_benchmark_slot("user-b")
    routes._release_benchmark_slot("user-b")
    await routes._reserve_benchmark_slot("user-b")  # allowed again
    routes._inflight_runs.clear()


@pytest.mark.asyncio
async def test_quota_is_per_user(monkeypatch):
    monkeypatch.setattr(settings, "BENCHMARK_MAX_RUNS_PER_USER_PER_DAY", 1)
    monkeypatch.setattr(routes, "count_benchmark_runs_since", lambda *_: 0)
    routes._inflight_runs.clear()

    await routes._reserve_benchmark_slot("user-c")
    await routes._reserve_benchmark_slot("user-d")  # a different user is unaffected
    routes._inflight_runs.clear()
