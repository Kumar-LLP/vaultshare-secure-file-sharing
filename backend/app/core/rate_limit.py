"""Redis-backed rate limiting and sliding-window counters."""

from __future__ import annotations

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
    # Admit only successful reservations. Rejected attempts must not extend
    # the wait or grow the sorted set indefinitely. Use the Redis server clock.
    retry_ms = await redis.eval(
        """
        local stamp = redis.call('TIME')
        local now = stamp[1] + stamp[2] / 1000000
        local window = tonumber(ARGV[1])
        local limit = tonumber(ARGV[2])
        local key = KEYS[1]
        redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
        local count = redis.call('ZCARD', key)
        if count >= limit then
            local oldest = redis.call('ZRANGE', key, count-limit, count-limit, 'WITHSCORES')
            return math.max(1, math.ceil((oldest[2] + window - now) * 1000))
        end
        redis.call('ZADD', key, now, ARGV[3])
        redis.call('EXPIRE', key, window + 1)
        return 0
        """,
        1, f"rl:{bucket}", window_seconds, limit, uuid.uuid4().hex,
    )
    if retry_ms:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=error_detail,
            headers={"Retry-After": str((retry_ms + 999) // 1000)},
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
