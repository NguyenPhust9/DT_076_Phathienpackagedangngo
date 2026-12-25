"""Polite read-only HTTP client: timeout, rate limiting, retries with exponential backoff.

* Retries on timeouts, connection errors and HTTP 429/500/502/503/504 (honours ``Retry-After``).
* Never retries 4xx other than 429 (e.g. 404 = deleted/renamed project is recorded, not retried).
* Identifies itself with a descriptive User-Agent.
* Secret headers (``apiKey``) are never logged.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from package_risk.settings import redact

log = logging.getLogger(__name__)
RETRY_STATUS = {429, 500, 502, 503, 504}
SECRET_HEADERS = {"apikey", "authorization"}


@dataclass
class FetchResult:
    url: str
    status: int | None
    content: bytes | None
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None
    attempts: int = 0
    elapsed_s: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.content is not None


@dataclass
class ClientStats:
    requests: int = 0
    retries: int = 0
    failures: int = 0
    not_found: int = 0
    rate_limited: int = 0


class PoliteClient:
    def __init__(
        self,
        user_agent: str,
        timeout_s: float = 30.0,
        max_retries: int = 4,
        backoff_base_s: float = 1.5,
        min_interval_s: float = 0.25,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        default_headers: dict[str, str] | None = None,
    ) -> None:
        if not user_agent:
            raise ValueError("A descriptive User-Agent is required")
        headers = {"User-Agent": user_agent, "Accept": "application/json"}
        headers.update(default_headers or {})
        self._client = httpx.Client(
            timeout=timeout_s, headers=headers, transport=transport, follow_redirects=True
        )
        self.max_retries = max_retries
        self.backoff_base_s = backoff_base_s
        self.min_interval_s = min_interval_s
        self._sleep = sleep
        self._clock = clock
        self._last_request: float | None = None
        self.stats = ClientStats()

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> PoliteClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _throttle(self) -> None:
        if self._last_request is not None:
            wait = self.min_interval_s - (self._clock() - self._last_request)
            if wait > 0:
                self._sleep(wait)
        self._last_request = self._clock()

    def _backoff(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                return min(float(retry_after), 120.0)
            except ValueError:
                pass
        return self.backoff_base_s * (2 ** (attempt - 1))

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> FetchResult:
        start = self._clock()
        last_error: str | None = None
        safe_headers = {k: v for k, v in (headers or {}).items() if k.lower() not in SECRET_HEADERS}
        for attempt in range(1, self.max_retries + 2):
            self._throttle()
            self.stats.requests += 1
            retry_after = None
            try:
                resp = self._client.get(url, params=params, headers=headers)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = f"{type(exc).__name__}: {redact(str(exc))}"
                log.warning("GET %s failed (attempt %d): %s", redact(url), attempt, last_error)
            else:
                status = resp.status_code
                if status == 200:
                    return FetchResult(str(resp.url), status, resp.content, dict(resp.headers), None,
                                       attempt, self._clock() - start)
                if status == 404:
                    self.stats.not_found += 1
                    return FetchResult(str(resp.url), status, None, dict(resp.headers), "HTTP 404",
                                       attempt, self._clock() - start)
                if status not in RETRY_STATUS:
                    self.stats.failures += 1
                    return FetchResult(str(resp.url), status, None, dict(resp.headers), f"HTTP {status}",
                                       attempt, self._clock() - start)
                if status == 429:
                    self.stats.rate_limited += 1
                retry_after = resp.headers.get("Retry-After")
                last_error = f"HTTP {status}"
                log.warning("GET %s -> %s (attempt %d) headers=%s", redact(url), status, attempt, safe_headers)
            if attempt <= self.max_retries:
                self.stats.retries += 1
                self._sleep(self._backoff(attempt, retry_after))
        self.stats.failures += 1
        status = int(last_error.split()[1]) if last_error and last_error.startswith("HTTP ") else None
        return FetchResult(url, status, None, {}, last_error, self.max_retries + 1, self._clock() - start)


def client_from_config(cfg: dict, min_interval_s: float | None = None, **kwargs) -> PoliteClient:
    net = cfg["network"]
    import os

    ua = net["user_agent"]
    contact = os.environ.get("PACKAGE_RISK_CONTACT", "").strip()
    if contact:
        ua = f"{ua} contact:{contact}"
    return PoliteClient(
        user_agent=ua,
        timeout_s=net["timeout_s"],
        max_retries=net["max_retries"],
        backoff_base_s=net["backoff_base_s"],
        min_interval_s=net["pypi_min_interval_s"] if min_interval_s is None else min_interval_s,
        **kwargs,
    )

