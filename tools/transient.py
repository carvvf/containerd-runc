"""Retry operations on remote services through transient failures.

GitHub's API, its download hosts and container registries can be unavailable for
minutes: on 2026-12-02 GHCR answered 503 or EOF for a quarter of an hour, and the same
operations succeeded a few minutes later. An operation run through with_retries is repeated with growing pauses
while it fails transiently. Definite answers (an authentication refusal, a missing
resource, a rate limit with a reset time) and validation errors fail at once, and a
failure that outlasts every attempt still fails, with its own error.
"""

from __future__ import annotations

import http.client
import os
import subprocess
import sys
import time
import urllib.error

# Statuses a later attempt can answer differently: request timeouts, rate limiting
# without a quota reset, and server-side failures. Other client errors are definite.
TRANSIENT_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


def setting(name, default):
    """Read a whole-number setting from the environment."""
    value = os.environ.get(name, str(default))
    if not value.isdigit():
        raise ValueError(f"{name} must be a whole number")
    return int(value)


def is_transient(error):
    """Tell whether repeating the operation that raised error can succeed.

    A failed command counts as transient: the only command run through with_retries is
    the registry read of an image digest, which fails on registry errors.
    """
    if isinstance(error, urllib.error.HTTPError):
        return error.code in TRANSIENT_STATUS
    return isinstance(error, (urllib.error.URLError, TimeoutError, ConnectionError,
                              http.client.HTTPException, subprocess.CalledProcessError))


def with_retries(description, operation, *, delay=None, attempts=None, sleep=None):
    """Return operation(), repeating it with growing pauses while it fails transiently.

    RETRY_ATTEMPTS (default 5) sets the number of attempts and RETRY_DELAY (default 30)
    the pause in seconds after the first failure, unless delay or attempts is given; the
    pause after failure N is N times it. sleep defaults to time.sleep, looked up at each
    call so that tests can replace it.
    """
    sleep = time.sleep if sleep is None else sleep
    attempts = setting("RETRY_ATTEMPTS", 5) if attempts is None else attempts
    delay = setting("RETRY_DELAY", 30) if delay is None else delay
    if attempts < 1:
        raise ValueError("RETRY_ATTEMPTS must be at least 1")
    for attempt in range(1, attempts + 1):
        try:
            return operation()
        except Exception as error:
            if not is_transient(error) or attempt == attempts:
                raise
            if isinstance(error, urllib.error.HTTPError):
                error.close()
            pause = delay * attempt
            print(f"{description} failed ({error}; attempt {attempt} of {attempts}); "
                  f"retrying in {pause} seconds.", file=sys.stderr, flush=True)
            sleep(pause)
    raise AssertionError("unreachable")
