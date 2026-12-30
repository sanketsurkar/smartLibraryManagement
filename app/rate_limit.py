"""Database-backed authentication throttling for Dr Hedgewar Library.
Works with SQLite (local) and PostgreSQL (Supabase).
"""
import hashlib
import os
import time
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy import Table, Column, String, Integer, BigInteger, MetaData, select, delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .models import engine, SCHEMA

LIMITS = {
    "/login": 10,
    "/password/change": 5,
    "/password/recover": 5,
    "/password/admin": 5,
}
WINDOW = 15 * 60
metadata = MetaData(schema=SCHEMA)
auth_rate_limits = Table(
    "auth_rate_limits", metadata,
    Column("bucket_key", String(64), primary_key=True),
    Column("window_start", BigInteger, nullable=False),
    Column("attempts", Integer, nullable=False),
)
# Create only this new table; never modify other application tables.
metadata.create_all(bind=engine, tables=[auth_rate_limits], checkfirst=True)


def _check_and_increment(ip: str, path: str):
    # Fixed 15-minute windows; atomic upsert handles concurrent workers.
    now = int(time.time())
    window_start = (now // WINDOW) * WINDOW
    salt = os.environ.get("SESSION_SECRET", "")
    key = hashlib.sha256(f"{salt}:{ip}:{path}".encode()).hexdigest()
    dialect = engine.dialect.name
    if dialect == "postgresql":
        stmt = pg_insert(auth_rate_limits).values(
            bucket_key=key, window_start=window_start, attempts=1
        )
    elif dialect == "sqlite":
        stmt = sqlite_insert(auth_rate_limits).values(
            bucket_key=key, window_start=window_start, attempts=1
        )
    else:
        raise RuntimeError(f"Unsupported database dialect for rate limiting: {dialect}")
    stmt = stmt.on_conflict_do_update(
        index_elements=[auth_rate_limits.c.bucket_key],
        set_={
            "attempts": (
                # Reset counter at the start of each new time window.
                __import__("sqlalchemy").case(
                    (auth_rate_limits.c.window_start == window_start,
                     auth_rate_limits.c.attempts + 1),
                    else_=1,
                )
            ),
            "window_start": window_start,
        },
    ).returning(auth_rate_limits.c.attempts)
    with engine.begin() as conn:
        count = conn.execute(stmt).scalar_one()
    retry_after = max(1, window_start + WINDOW - now)
    return count <= LIMITS[path], retry_after


async def rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    if request.method != "POST" or path not in LIMITS:
        return await call_next(request)
    # Do not trust unverified X-Forwarded-For supplied by the client.
    # request.client.host is valid only after trusted proxy configuration.
    ip = request.client.host if request.client else "unknown"
    try:
        allowed, retry_after = await run_in_threadpool(_check_and_increment, ip, path)
    except Exception:
        # Fail closed for sensitive authentication endpoints.
        return JSONResponse(status_code=503, content={"message": "Authentication temporarily unavailable."})
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"message": "Too many attempts. Please try again later."},
            headers={"Retry-After": str(retry_after)},
        )
    return await call_next(request)
