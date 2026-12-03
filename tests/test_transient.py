"""Offline tests for the retries of GitHub, download and registry access through
transient failures.

No network or Docker is needed; pauses are recorded instead of slept.
"""

from contextlib import redirect_stderr
import io
import os
import subprocess
import unittest
import urllib.error
from email.message import Message
from unittest.mock import patch

from tools import build_inputs
from tools import github
from tools import transient

RELEASES = "https://api.github.com/repos/carvvf/containerd-runc/releases"


def http_error(status, body=b"", **headers):
    message = Message()
    for name, value in headers.items():
        message[name.replace("_", "-")] = value
    return urllib.error.HTTPError(RELEASES, status, "status", message, io.BytesIO(body))


def response(body):
    stream = io.BytesIO(body)
    stream.headers = Message()
    return stream


class Flaky:
    """Raise the given errors in turn, then return result."""

    def __init__(self, errors, result=None):
        self.errors = list(errors)
        self.result = result
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return self.result() if callable(self.result) else self.result


class RetryTestCase(unittest.TestCase):
    def setUp(self):
        sleep = patch.object(transient.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)
        environment = patch.dict(os.environ, {"GH_TOKEN": "test-token"})
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("RETRY_ATTEMPTS", "RETRY_DELAY"):
            os.environ.pop(name, None)
        stderr = redirect_stderr(io.StringIO())
        self.stderr = stderr.__enter__()
        self.addCleanup(stderr.__exit__, None, None, None)

    def pauses(self):
        return [call.args[0] for call in self.sleep.call_args_list]


class WithRetriesTests(RetryTestCase):
    def test_transient_failures_are_retried_with_growing_pauses(self):
        operation = Flaky([urllib.error.URLError("EOF"), http_error(503), TimeoutError()], "done")
        self.assertEqual(transient.with_retries("Operation", operation), "done")
        self.assertEqual(operation.calls, 4)
        self.assertEqual(self.pauses(), [30, 60, 90])
        self.assertIn("attempt 1 of 5", self.stderr.getvalue())

    def test_definite_answers_fail_at_once(self):
        for error in (http_error(401), http_error(403), http_error(404), ValueError("bad digest")):
            with self.subTest(error=error):
                operation = Flaky([error])
                with self.assertRaises(type(error)):
                    transient.with_retries("Operation", operation)
                self.assertEqual(operation.calls, 1)
        self.sleep.assert_not_called()

    def test_failure_that_outlasts_every_attempt_keeps_its_error(self):
        operation = Flaky([http_error(502)] * 5)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            transient.with_retries("Operation", operation)
        self.assertEqual(caught.exception.code, 502)
        self.assertEqual(operation.calls, 5)
        self.assertEqual(self.pauses(), [30, 60, 90, 120])

    def test_environment_sets_attempts_and_pause(self):
        os.environ.update(RETRY_ATTEMPTS="2", RETRY_DELAY="0")
        operation = Flaky([ConnectionResetError()] * 2)
        with self.assertRaises(ConnectionResetError):
            transient.with_retries("Operation", operation)
        self.assertEqual((operation.calls, self.pauses()), (2, [0]))

    def test_invalid_settings_are_rejected(self):
        cases = (("RETRY_ATTEMPTS", "0"), ("RETRY_ATTEMPTS", "-1"), ("RETRY_DELAY", "1.5"), ("RETRY_DELAY", ""))
        for name, value in cases:
            with self.subTest(name=name, value=value), patch.dict(os.environ, {name: value}):
                operation = Flaky([])
                with self.assertRaises(ValueError):
                    transient.with_retries("Operation", operation)
                self.assertEqual(operation.calls, 0)


class GitHubRetryTests(RetryTestCase):
    def test_read_is_retried_through_server_errors(self):
        urlopen = Flaky([http_error(503), urllib.error.URLError("EOF")], lambda: response(b'{"id": 1}'))
        with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
            value, _ = github.api_request(f"{RELEASES}/1")
        self.assertEqual(value, {"id": 1})
        self.assertEqual(urlopen.calls, 3)

    def test_publication_patch_is_retried(self):
        urlopen = Flaky([http_error(502)], lambda: response(b'{"draft": false}'))
        with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
            value, _ = github.api_request(f"{RELEASES}/1", method="PATCH", data={"draft": False})
        self.assertEqual(value, {"draft": False})
        self.assertEqual(urlopen.calls, 2)

    def test_creation_and_deletion_are_not_retried(self):
        for method in ("POST", "DELETE"):
            with self.subTest(method=method):
                urlopen = Flaky([http_error(503)])
                with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
                    with self.assertRaises(urllib.error.HTTPError):
                        github.api_request(RELEASES, method=method, data={"tag_name": "x"})
                self.assertEqual(urlopen.calls, 1)
        self.sleep.assert_not_called()

    def test_rate_limit_is_reported_at_once(self):
        error = http_error(403, b"API rate limit exceeded", X_RateLimit_Remaining="0", X_RateLimit_Reset="1893456000")
        urlopen = Flaky([error])
        with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
            with self.assertRaisesRegex(ValueError, "rate limit exceeded"):
                github.api_request(f"{RELEASES}/1")
        self.assertEqual(urlopen.calls, 1)
        self.sleep.assert_not_called()

    def test_download_is_retried_but_not_a_missing_file(self):
        urlopen = Flaky([urllib.error.URLError("reset")], lambda: response(b"content"))
        with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
            self.assertEqual(github.download("https://go.dev/dl/go.tar.gz"), b"content")
        self.assertEqual(urlopen.calls, 2)
        urlopen = Flaky([http_error(404)])
        with patch.object(github.urllib.request, "urlopen", side_effect=urlopen):
            with self.assertRaises(urllib.error.HTTPError):
                github.download("https://go.dev/dl/missing.tar.gz")
        self.assertEqual(urlopen.calls, 1)

    def test_digest_read_is_retried(self):
        output = "Name: example\nDigest:    sha256:" + "a" * 64 + "\n"
        check_output = Flaky([subprocess.CalledProcessError(1, "docker")], output)
        with patch.object(build_inputs.subprocess, "check_output", side_effect=check_output):
            self.assertEqual(build_inputs.image_digest("ubuntu:26.04"), "sha256:" + "a" * 64)
        self.assertEqual(check_output.calls, 2)


if __name__ == "__main__":
    unittest.main()
