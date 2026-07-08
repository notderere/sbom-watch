"""Shared retry policy for registry enrichers.

Retries are limited to genuinely transient failures: transport/network errors
and 429/5xx responses. Definitive answers such as 404 (package does not exist
on the registry) must not be retried — each retry burns seconds of exponential
backoff per package and can never succeed.
"""

from __future__ import annotations

import httpx
from tenacity import retry_if_exception


def _is_transient(exc: BaseException) -> bool:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return code == 429 or code >= 500
    return isinstance(exc, httpx.TransportError)


retry_on_transient = retry_if_exception(_is_transient)
