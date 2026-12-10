"""Offline catalog recovery and fail-closed selection through the real shell entrypoints."""

import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
RESOLVER = next(
    path for path in (
        ROOT / "tools/trivy_image.sh",
        ROOT / "scripts/trivy/trivy_image.sh",
        ROOT / "scripts/trivy/resolve-version.sh",
    ) if path.exists()
)
HELPER = ROOT / "scripts/trivy/fetch-tags.sh"
LINE = re.search(r"TRIVY_(?:LINE|SERIES)=['\"]([^'\"]+)", RESOLVER.read_text())[1]
CATALOG = f"https://hub.docker.com/v2/repositories/aquasec/trivy/tags?page_size=100&name={LINE}."

FAKE_CURL = '''
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
work = Path(os.environ["CATALOG_TEST_WORK"])
with (work / "requests").open("a") as stream:
    stream.write(json.dumps(args) + "\\n")
number = len((work / "requests").read_text().splitlines()) - 1
responses = json.loads((work / "responses").read_text())
answer = responses[min(number, len(responses) - 1)]
status = answer.get("status", 200)
headers = "HTTP/2 " + str(status) + "\\r\\n"
headers += "".join(name + ": " + value + "\\r\\n"
                   for name, value in answer.get("headers", {}).items())
Path(args[args.index("--dump-header") + 1]).write_text(headers + "\\r\\n")
Path(args[args.index("--output") + 1]).write_text(answer.get("body", ""))
sys.stdout.write(str(status))
sys.stderr.write(answer.get("error", ""))
sys.exit(answer.get("exit", 0))
'''


def page(*tags, count=None, next_url=None):
    return {
        "count": len(tags) if count is None else count,
        "results": [{"name": tag} for tag in tags],
        "next": next_url,
    }


def answer(data=None, **options):
    if data is None:
        data = page(f"{LINE}.2", f"{LINE}.10", f"{LINE}.99-rc1", "canary")
    return dict(body=json.dumps(data), **options)


class CatalogResolverTests(unittest.TestCase):
    def run_script(self, responses, *, helper_url=None, args=(), floor=None):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            fake = work / "curl"
            fake.write_text(f"#!{sys.executable}\n" + FAKE_CURL)
            fake.chmod(0o775)
            sleeper = work / "sleep"
            sleeper.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$1" >> "${CATALOG_TEST_WORK}/sleeps"\n'
            )
            sleeper.chmod(0o775)
            (work / "responses").write_text(json.dumps(responses))
            resolver = RESOLVER
            if floor is not None:
                # Exercise a higher reviewed floor without changing repository policy.
                fixture = work / "repo"
                resolver = fixture / RESOLVER.relative_to(ROOT)
                resolver.parent.mkdir(parents=True, exist_ok=True)
                resolver.write_text(re.sub(
                    r"(TRIVY_FLOOR=['\"])[^'\"]+", rf"\g<1>{floor}", RESOLVER.read_text()
                ))
                helper = fixture / HELPER.relative_to(ROOT)
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text(HELPER.read_text())
            command = ["bash", str(resolver), *args]
            if helper_url is not None:
                command = ["bash", str(HELPER), helper_url]
            environment = dict(os.environ, PATH=str(work) + os.pathsep + os.environ["PATH"],
                               CATALOG_TEST_WORK=str(work))
            # A local explicit override must not leak into unrelated selection cases.
            environment.pop("TRIVY_VERSION", None)
            result = subprocess.run(command, env=environment, capture_output=True,
                                    text=True, timeout=5, check=False)
            requests = [json.loads(line) for line in (work / "requests").read_text().splitlines()] \
                if (work / "requests").exists() else []
            sleeps = [int(value) for value in (work / "sleeps").read_text().splitlines()] \
                if (work / "sleeps").exists() else []
            return result, requests, sleeps

    def assert_selected(self, result, version=None):
        version = f"{LINE}.10" if version is None else version
        expected = version if RESOLVER.name == "resolve-version.sh" else "aquasec/trivy:" + version
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected + "\n")

    def test_selects_newest_stable_patch_numerically(self):
        result, requests, sleeps = self.run_script([answer()])
        self.assert_selected(result)
        self.assertEqual(len(requests), 1)
        self.assertEqual(sleeps, [])

    def test_recovers_from_catalog_http_failures(self):
        for status in (404, 408, 425, 429, 500, 502, 503, 504, 522, 524):
            with self.subTest(status=status):
                result, requests, sleeps = self.run_script([answer(status=status), answer()])
                self.assert_selected(result)
                self.assertEqual(len(requests), 2)
                self.assertEqual(sleeps, [2])
                self.assertIn(f"HTTP {status}", result.stderr)
                self.assertNotIn("::warning", result.stderr)

    def test_persistent_failure_exhausts_four_attempts_without_output(self):
        result, requests, sleeps = self.run_script([answer(status=404)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(requests), 4)
        self.assertEqual(sleeps, [2, 4, 8])

    def test_authentication_and_other_client_errors_fail_immediately(self):
        for status in (400, 401, 403, 405, 410):
            with self.subTest(status=status):
                result, requests, sleeps = self.run_script([answer(status=status), answer()])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(requests), 1)
                self.assertEqual(sleeps, [])

    def test_transport_recovery_discards_partial_bodies(self):
        for code in (6, 7, 18, 28, 52, 56, 92):
            with self.subTest(code=code):
                result, requests, sleeps = self.run_script([
                    {"status": 200, "exit": code, "body": '{"count":', "error": "transfer failed"},
                    answer(),
                ])
                self.assert_selected(result)
                self.assertEqual(len(requests), 2)
                self.assertEqual(sleeps, [2])

    def test_certificate_and_local_configuration_errors_are_not_retried(self):
        for code in (3, 23, 58, 60, 77):
            with self.subTest(code=code):
                result, requests, sleeps = self.run_script([
                    {"status": 0, "exit": code, "body": "", "error": "permanent failure"}, answer()
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(requests), 1)
                self.assertEqual(sleeps, [])

    def test_honors_retry_after_seconds(self):
        result, _, sleeps = self.run_script([
            answer(status=429, headers={"Retry-After": "7"}), answer()
        ])
        self.assert_selected(result)
        self.assertEqual(sleeps, [7])

    def test_retry_after_accepts_optional_whitespace_and_leading_zeroes(self):
        result, _, sleeps = self.run_script([
            answer(status=429, headers={"Retry-After": "00000000007 \t"}), answer()
        ])
        self.assert_selected(result)
        self.assertEqual(sleeps, [7])

    def test_invalid_optional_retry_hint_keeps_bounded_backoff(self):
        result, _, sleeps = self.run_script([
            answer(status=503, headers={"Retry-After": "invalid"}), answer()
        ])
        self.assert_selected(result)
        self.assertEqual(sleeps, [2])

    def test_honors_retry_after_http_date(self):
        future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=12)
        header = future.strftime("%a, %d %b %Y %H:%M:%S GMT")
        result, _, sleeps = self.run_script([
            answer(status=503, headers={"Retry-After": header}), answer()
        ])
        self.assert_selected(result)
        self.assertEqual(len(sleeps), 1)
        self.assertGreater(sleeps[0], 2)
        self.assertLessEqual(sleeps[0], 12)

    def test_does_not_retry_earlier_than_a_hint_exceeding_the_budget(self):
        result, requests, sleeps = self.run_script([
            answer(status=503, headers={"Retry-After": "151"}), answer()
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(requests), 1)
        self.assertEqual(sleeps, [])
        self.assertIn("budget", result.stderr)

    def test_follows_all_pages_before_selecting(self):
        second = CATALOG + "&page=2"
        result, requests, _ = self.run_script([
            answer(page(f"{LINE}.1", f"{LINE}.2", count=3, next_url=second)),
            answer(page(f"{LINE}.10", count=3)),
        ])
        self.assert_selected(result)
        self.assertEqual([request[-1] for request in requests], [CATALOG, second])

    def test_failed_later_page_does_not_select_from_the_first_page(self):
        result, requests, _ = self.run_script([
            answer(page(f"{LINE}.2", count=2, next_url=CATALOG + "&page=2")),
            answer(status=503),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(requests), 5)

    def test_malformed_success_response_is_not_hidden_by_retry(self):
        result, requests, _ = self.run_script([{"body": "not JSON"}, answer()])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(requests), 1)

    def test_invalid_page_shapes_fail_without_selecting(self):
        invalid = [[], {}, {"count": 1, "results": [], "next": None},
                   {"count": 1, "results": "not an array", "next": None},
                   {"count": 1, "results": [{"name": f"{LINE}.2"}]},
                   {"count": 0, "results": [], "next": 7},
                   {"count": True, "results": [], "next": None},
                   {"count": 1.5, "results": [], "next": None},
                   {"count": -1, "results": [], "next": None},
                   {"count": 1, "results": [{}], "next": None},
                   {"count": 1, "results": [{"name": 42}], "next": None},
                   page(f"{LINE}.2", f"{LINE}.10\n"),
                   page(f"{LINE}.2", f"{LINE}.10\x00"),
                   {"count": 0, "results": [], "next": CATALOG + "&page=2"}]
        for data in invalid:
            with self.subTest(data=data):
                result, requests, _ = self.run_script([answer(data)])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(requests), 1)

    def test_pagination_loop_fails_instead_of_using_partial_results(self):
        result, requests, _ = self.run_script([
            answer(page(f"{LINE}.2", count=2, next_url=CATALOG))
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(requests), 1)

    def test_rejects_non_catalog_pagination_without_fetching_it(self):
        result, requests, _ = self.run_script([
            answer(page(f"{LINE}.2", count=2, next_url="https://example.com/tags"))
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(requests), 1)

    def test_changed_page_count_fails_instead_of_accepting_an_incomplete_catalog(self):
        result, _, _ = self.run_script([
            answer(page(f"{LINE}.2", count=2, next_url=CATALOG + "&page=2")),
            answer(page(f"{LINE}.10", count=3)),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_repeated_tags_do_not_hide_an_omitted_tag_during_pagination(self):
        result, _, _ = self.run_script([
            answer(page(f"{LINE}.2", count=2, next_url=CATALOG + "&page=2")),
            answer(page(f"{LINE}.2", count=2)),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_no_matching_release_does_not_fall_back_to_latest(self):
        result, _, _ = self.run_script([answer(page("latest", "canary", f"{LINE}.10-rc1"))])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_reviewed_floor_is_enforced_after_resolution(self):
        result, _, _ = self.run_script([answer(page(f"{LINE}.1"))], floor=f"{LINE}.2")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("below", result.stderr)

    def test_curl_requests_keep_tls_validation_and_bounded_transfer_times(self):
        result, requests, _ = self.run_script([answer()])
        self.assert_selected(result)
        options = requests[0]
        self.assertEqual(options[0], "--disable")
        self.assertNotIn("--insecure", options)
        self.assertNotIn("-k", options)
        self.assertEqual(options[options.index("--retry") + 1], "0")
        self.assertEqual(options[options.index("--proto") + 1], "=https")
        self.assertLessEqual(int(options[options.index("--connect-timeout") + 1]), 5)
        self.assertLessEqual(int(options[options.index("--max-time") + 1]), 30)

    def test_catalog_retry_policy_cannot_be_used_for_missing_image_manifests(self):
        result, requests, sleeps = self.run_script(
            [answer()], helper_url="https://registry-1.docker.io/v2/aquasec/trivy/manifests/missing"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(requests, [])
        self.assertEqual(sleeps, [])

    if RESOLVER.name == "resolve-version.sh":
        def test_metadata_flags_do_not_fetch_the_catalog(self):
            floor = re.search(r"TRIVY_FLOOR=['\"]([^'\"]+)", RESOLVER.read_text())[1]
            for flag, expected in (("--series", LINE), ("--floor", floor)):
                with self.subTest(flag=flag):
                    result, requests, sleeps = self.run_script([answer()], args=(flag,))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected + "\n")
                    self.assertEqual(requests, [])
                    self.assertEqual(sleeps, [])


if __name__ == "__main__":
    unittest.main()
