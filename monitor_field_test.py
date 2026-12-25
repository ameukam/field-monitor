"""Unit tests for monitor_field.py parsers, deduplication, and retries."""

from __future__ import annotations

import contextlib
import datetime
import email.message
import io
import pathlib
import tempfile
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

import monitor_field

SAMPLE_ARXIV_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>http://arxiv.org/abs/2612.00001v1</id>
    <published>2026-12-20T12:00:00Z</published>
    <updated>2026-12-21T00:00:00Z</updated>
    <title>Hardening Kubernetes Admission
      Control</title>
    <author><name>Alice Example</name></author>
    <author><name>Bob Example</name></author>
    <category term="cs.CR" />
  </entry>
  <entry>
    <id>http://arxiv.org/abs/2601.00002v1</id>
    <published>2026-01-05T00:00:00Z</published>
    <title>Older Paper</title>
    <author><name>Old Author</name></author>
    <category term="cs.DC" />
  </entry>
</feed>
"""


def _http_error(
    code: int, headers: dict[str, str]
) -> urllib.error.HTTPError:
    msg = email.message.Message()
    for key, val in headers.items():
        msg[key] = val
    return urllib.error.HTTPError(
        "https://api.github.com/search/issues", code, "Rate limited", msg, None
    )


class MonitorFieldTests(unittest.TestCase):
    """Tests for parsers, concurrency isolation, rate limits, and dedup."""

    cutoff = datetime.datetime(2026, 12, 1, tzinfo=datetime.UTC)

    def test_parse_arxiv_filters_old_and_normalizes_whitespace(self) -> None:
        items = monitor_field.parse_arxiv_xml(SAMPLE_ARXIV_XML, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-20")
        self.assertEqual(
            items[0].title, "Hardening Kubernetes Admission Control"
        )
        self.assertEqual(items[0].url, "https://arxiv.org/abs/2612.00001v1")
        self.assertIn("Alice Example, Bob Example", items[0].detail)

    def test_parse_openalex_filters_window(self) -> None:
        payload = {
            "results": [
                {
                    "display_name": "Sandbox Isolation on K8s",
                    "publication_date": "2026-12-10",
                    "doi": "https://doi.org/10.1145/example",
                    "primary_location": {
                        "source": {"display_name": "USENIX"}
                    },
                    "authorships": [
                        {"author": {"display_name": "Jane Doe"}}
                    ],
                },
                {
                    "display_name": "Too Old",
                    "publication_date": "2026-11-15",
                    "id": "https://openalex.org/W1",
                },
            ]
        }
        items = monitor_field.parse_openalex_json(payload, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "Sandbox Isolation on K8s")
        self.assertEqual(items[0].detail, "Jane Doe | USENIX")

    def test_parse_github_issues_tells_pull_requests_from_issues(self) -> None:
        payload = {
            "items": [
                {
                    "number": 7,
                    "title": "Fix empty  JSONPatch",
                    "html_url": "https://github.com/kubernetes/kubernetes/pull/7",
                    "created_at": "2026-12-18T10:00:00Z",
                    "pull_request": {},
                },
                {
                    "number": 8,
                    "title": "MAP panics",
                    "html_url": "https://github.com/kubernetes/kubernetes/issues/8",
                    "created_at": "2026-12-19T10:00:00Z",
                },
            ]
        }
        items = monitor_field.parse_github_issues(
            payload, "kubernetes/kubernetes", "MAP"
        )
        self.assertEqual(
            items[0].title, "kubernetes/kubernetes#7: Fix empty JSONPatch"
        )
        self.assertEqual(items[0].date, "2026-12-18")
        self.assertEqual(
            [item.detail for item in items], ["PR, MAP", "Issue, MAP"]
        )

    def test_parse_k8s_cves_filters_window(self) -> None:
        payload = {
            "items": [
                {
                    "id": "CVE-2026-99999",
                    "date_published": "2026-12-19T00:01:10Z",
                    "summary": "apiserver admission bypass",
                    "url": "https://github.com/kubernetes/kubernetes/issues/999999",
                },
                {
                    "id": "CVE-2026-00001",
                    "date_published": "2026-10-01T00:00:00Z",
                    "summary": "old issue",
                    "url": "https://github.com/kubernetes/kubernetes/issues/1",
                },
            ]
        }
        items = monitor_field.parse_k8s_cves(payload, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-19")
        self.assertIn("CVE-2026-99999", items[0].title)

    def test_canonical_url_normalizes_arxiv_doi_and_fragments(self) -> None:
        expected = "https://arxiv.org/abs/2612.35218"
        for variant in (
            "http://arxiv.org/abs/2612.35218v1",
            "https://arxiv.org/abs/2612.35218v2",
            "https://arxiv.org/pdf/2612.35218v1.pdf",
            "https://doi.org/10.48550/arXiv.2612.35218",
            "http://dx.doi.org/10.48550/arxiv.2612.35218/",
        ):
            self.assertEqual(monitor_field.canonical_url(variant), expected)
        self.assertEqual(
            monitor_field.canonical_url(
                "https://github.com/kubernetes/enhancements/pull/6570/#top"
            ),
            "https://github.com/kubernetes/enhancements/pull/6570",
        )
        comment_url = (
            "https://github.com/kubernetes/enhancements/issues/4443"
            "#issuecomment-7534008083"
        )
        self.assertEqual(
            monitor_field.canonical_url(comment_url), comment_url
        )

    def test_parse_github_comments_filters_window_and_truncates(self) -> None:
        long_line = "x" * 150
        comments = [
            {
                "created_at": "2026-12-20T10:00:00Z",
                "user": {"login": "alice"},
                "body": f"\n\n{long_line}\nsecond line",
                "html_url": (
                    "https://github.com/kubernetes/enhancements/issues/4443"
                    "#issuecomment-1"
                ),
            },
            {
                "created_at": "2026-11-01T10:00:00Z",
                "user": {"login": "bob"},
                "body": "too old",
                "html_url": (
                    "https://github.com/kubernetes/enhancements/issues/4443"
                    "#issuecomment-0"
                ),
            },
        ]
        items = monitor_field.parse_github_comments(
            comments, "kubernetes/enhancements", 4443, "KEP-4443", self.cutoff
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-20")
        self.assertTrue(
            items[0].title.startswith("kubernetes/enhancements#4443 (@alice): ")
        )
        self.assertTrue(items[0].title.endswith("..."))
        self.assertEqual(items[0].detail, "Comment, KEP-4443")

    def test_fetch_watches_isolates_errors_and_deduplicates_urls(self) -> None:
        shared = monitor_field.Item(
            date="2026-12-18",
            title="shared",
            url="https://github.com/kubernetes/enhancements/pull/6570",
        )

        def fetch_one(repo: str) -> list[monitor_field.Item]:
            if repo == "gone/repo":
                raise OSError("HTTP Error 404: Not Found")
            return [
                shared,
                monitor_field.Item(
                    date="2026-12-18", title=repo, url=f"https://x/{repo}"
                ),
            ]

        items, errors = monitor_field.fetch_watches(
            ("ok/repo", "gone/repo", "ok/other"), fetch_one, lambda r: r
        )
        self.assertEqual(
            [item.title for item in items], ["shared", "ok/repo", "ok/other"]
        )
        self.assertEqual(errors, ["gone/repo -> HTTP Error 404: Not Found"])

    def test_http_get_retries_once_on_rate_limit(self) -> None:
        body = mock.MagicMock()
        body.__enter__.return_value.read.return_value = b"ok"
        with (
            mock.patch.object(
                urllib.request,
                "urlopen",
                side_effect=[_http_error(429, {"Retry-After": "3"}), body],
            ) as urlopen,
            mock.patch.object(time, "sleep") as sleep,
        ):
            self.assertEqual(
                monitor_field.http_get("https://example.invalid"), b"ok"
            )
            self.assertEqual(urlopen.call_count, 2)
            sleep.assert_called_once_with(3.0)

    def test_http_get_does_not_retry_plain_403(self) -> None:
        with (
            mock.patch.object(
                urllib.request,
                "urlopen",
                side_effect=_http_error(403, {}),
            ),
            mock.patch.object(time, "sleep") as sleep,
            self.assertRaises(urllib.error.HTTPError),
        ):
            monitor_field.http_get("https://example.invalid")
        sleep.assert_not_called()

    def test_build_report_deduplicates_across_sources_and_runs(self) -> None:
        arxiv_paper = monitor_field.Item(
            date="2026-12-21",
            title="AgentENV: Scaling Environments",
            url="https://arxiv.org/abs/2612.35218v1",
        )
        openalex_same_arxiv = monitor_field.Item(
            date="2026-12-21",
            title="AgentENV: Scaling Environments",
            url="https://doi.org/10.48550/arxiv.2612.35218",
        )
        openalex_same_title = monitor_field.Item(
            date="2026-12-21",
            title="AgentENV: Scaling Environments.",
            url="https://doi.org/10.1145/different-doi",
        )
        cve = monitor_field.Item(
            date="2026-12-20",
            title="CVE-2026-99999: bug",
            url="https://github.com/kubernetes/kubernetes/issues/999999",
        )
        cve_as_issue = monitor_field.Item(
            date="2026-12-20",
            title="kubernetes/kubernetes#999999: bug",
            url="https://github.com/kubernetes/kubernetes/issues/999999",
        )
        other_issue = monitor_field.Item(
            date="2026-12-21",
            title="kubernetes/enhancements#6570: KEP",
            url="https://github.com/kubernetes/enhancements/pull/6570",
        )

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                monitor_field, "fetch_arxiv", return_value=[arxiv_paper]
            ),
            mock.patch.object(
                monitor_field,
                "fetch_openalex",
                return_value=([openalex_same_arxiv, openalex_same_title], []),
            ),
            mock.patch.object(
                monitor_field, "fetch_k8s_cves", return_value=[cve]
            ),
            mock.patch.object(
                monitor_field,
                "fetch_github_thread_comments",
                return_value=([], []),
            ),
            mock.patch.object(
                monitor_field,
                "fetch_github_issues",
                return_value=([cve_as_issue, other_issue, other_issue], []),
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            out = pathlib.Path(tmp) / "digest.md"
            argv = ["--seen-dir", tmp, "--out", str(out), "--strict"]
            self.assertEqual(monitor_field.main(argv), 0)

            papers_text = (pathlib.Path(tmp) / "digest-papers.md").read_text()
            self.assertEqual(papers_text.count("AgentENV"), 1)

            main_text = out.read_text()
            self.assertEqual(main_text.count("issues/999999"), 1)
            self.assertIn("CVE-2026-99999", main_text)
            self.assertEqual(main_text.count("pull/6570"), 1)

            (seen_file,) = pathlib.Path(tmp).glob("*.seen")
            self.assertEqual(
                seen_file.read_text().split(),
                [
                    "https://arxiv.org/abs/2612.35218",
                    "https://doi.org/10.1145/different-doi",
                    "https://github.com/kubernetes/kubernetes/issues/999999",
                    "https://github.com/kubernetes/enhancements/pull/6570",
                ],
            )

            # A v2 arXiv bump on the next run is still suppressed by .seen.
            v2_paper = monitor_field.Item(
                date="2026-12-22",
                title="AgentENV: Scaling Environments",
                url="https://arxiv.org/abs/2612.35218v2",
            )
            with mock.patch.object(
                monitor_field, "fetch_arxiv", return_value=[v2_paper]
            ):
                self.assertEqual(monitor_field.main(argv), 0)
            self.assertNotIn(
                "AgentENV",
                (pathlib.Path(tmp) / "digest-papers.md").read_text(),
            )
            self.assertNotIn("pull/6570", out.read_text())

    def test_legacy_raw_seen_urls_suppress_canonical_aliases(self) -> None:
        v2_from_v1 = monitor_field.Item(
            date="2026-12-22",
            title="Legacy Paper One",
            url="https://arxiv.org/abs/2612.35218v2",
        )
        abs_from_doi = monitor_field.Item(
            date="2026-12-22",
            title="Legacy Paper Two",
            url="https://arxiv.org/abs/2612.99999v1",
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                monitor_field,
                "fetch_arxiv",
                return_value=[v2_from_v1, abs_from_doi],
            ),
            mock.patch.object(
                monitor_field, "fetch_openalex", return_value=([], [])
            ),
            mock.patch.object(monitor_field, "fetch_k8s_cves", return_value=[]),
            mock.patch.object(
                monitor_field,
                "fetch_github_thread_comments",
                return_value=([], []),
            ),
            mock.patch.object(
                monitor_field, "fetch_github_issues", return_value=([], [])
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            (pathlib.Path(tmp) / "2026-12-24.seen").write_text(
                "http://arxiv.org/abs/2612.35218v1\n"
                "https://doi.org/10.48550/arXiv.2612.99999\n",
                encoding="utf-8",
            )
            out = pathlib.Path(tmp) / "digest.md"
            argv = ["--seen-dir", tmp, "--out", str(out), "--strict"]
            self.assertEqual(monitor_field.main(argv), 0)
            papers_text = (pathlib.Path(tmp) / "digest-papers.md").read_text()
            self.assertNotIn("Legacy Paper", papers_text)


if __name__ == "__main__":
    unittest.main()
