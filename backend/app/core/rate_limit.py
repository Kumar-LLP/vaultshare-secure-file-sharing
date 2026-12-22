"""Redis-backed rate limiting and sliding-window counters."""

from __future__ import annotations

import time
import uuid

from fastapi import HTTPException, status
from redis.asyncio import Redis


async def check_rate_limit(
    redis: Redis,
    bucket: str,
    limit: int,
    window_seconds: int,
    error_detail: str = "Too many requests. Please try again later.",
) -> None:
    """Sliding-window rate limiter using Redis sorted sets."""
    now = time.time()
    cutoff = now - window_seconds
    key = f"rl:{bucket}"
    member = f"{now}:{uuid.uuid4().hex[:8]}"

    pipe = redis.pipeline(transaction=True)
    pipe.zremrangebyscore(key, 0, cutoff)
    pipe.zadd(key, {member: now})
    pipe.zcard(key)
    pipe.expire(key, window_seconds + 5)
    _, _, count, _ = await pipe.execute()

    if int(count) > limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=error_detail,
            headers={"Retry-After": str(window_seconds)},
        )


async def increment_window_counter(redis: Redis, bucket: str, window_seconds: int) -> int:
    key = f"cnt:{bucket}"
    pipe = redis.pipeline(transaction=True)
    pipe.incr(key)
    pipe.expire(key, window_seconds)
    count, _ = await pipe.execute()
    return int(count)


async def reset_counter(redis: Redis, bucket: str) -> None:
    await redis.delete(f"cnt:{bucket}")
