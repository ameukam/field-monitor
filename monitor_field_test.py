"""Unit tests for hack/monitor_field.py parsers and window filtering."""

from __future__ import annotations

from datetime import datetime, timezone
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import monitor_field as mf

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


class MonitorFieldTests(unittest.TestCase):
    cutoff = datetime(2026, 12, 1, tzinfo=timezone.utc)

    def test_parse_arxiv_filters_old_and_normalizes_whitespace(self) -> None:
        items = mf.parse_arxiv_xml(SAMPLE_ARXIV_XML, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-20")
        self.assertEqual(items[0].title, "Hardening Kubernetes Admission Control")
        self.assertIn("Alice Example, Bob Example", items[0].detail)

    def test_parse_openalex_filters_window(self) -> None:
        payload = {
            "results": [
                {
                    "display_name": "Sandbox Isolation on K8s",
                    "publication_date": "2026-12-10",
                    "doi": "https://doi.org/10.1145/example",
                    "primary_location": {"source": {"display_name": "USENIX"}},
                    "authorships": [{"author": {"display_name": "Jane Doe"}}],
                },
                {
                    "display_name": "Too Old",
                    "publication_date": "2026-11-15",
                    "id": "https://openalex.org/W1",
                },
            ]
        }
        items = mf.parse_openalex_json(payload, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "Sandbox Isolation on K8s")
        self.assertEqual(items[0].detail, "Jane Doe | USENIX")

    def test_parse_github_commits_truncates_sha_and_subject(self) -> None:
        commits = [
            {
                "sha": "0123456789abcdef",
                "html_url": "https://github.com/kubernetes/kubernetes/commit/0123456789",
                "commit": {
                    "committer": {"date": "2026-12-18T10:00:00Z"},
                    "message": "Fix empty JSONPatch reserialize\n\nBody text",
                },
            }
        ]
        items = mf.parse_github_commits(commits, "kubernetes/kubernetes", "MAP")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-18")
        self.assertEqual(
            items[0].title,
            "kubernetes/kubernetes@0123456789: Fix empty JSONPatch reserialize",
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
        items = mf.parse_k8s_cves(payload, self.cutoff)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].date, "2026-12-19")
        self.assertIn("CVE-2026-99999", items[0].title)

    def test_parse_github_releases_filters_window_and_flags_prerelease(self) -> None:
        releases = [
            {
                "tag_name": "v1.39.0-beta.0",
                "published_at": "2026-12-20T10:00:00Z",
                "html_url": "https://github.com/kubernetes/kubernetes/releases/tag/v1.39.0-beta.0",
                "prerelease": True,
            },
            {"tag_name": "v1.38.0", "published_at": "2026-11-16T10:00:00Z"},
        ]
        items = mf.parse_github_releases(
            releases, "kubernetes/kubernetes", "Kubernetes", self.cutoff
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "kubernetes/kubernetes v1.39.0-beta.0")
        self.assertEqual(items[0].detail, "Kubernetes, pre-release")

    def test_fetch_watches_keeps_items_when_one_watch_fails(self) -> None:
        def fetch_one(repo: str, label: str) -> list[mf.Item]:
            if repo == "gone/repo":
                raise OSError("HTTP Error 404: Not Found")
            return [mf.Item(date="2026-12-18", title=repo, url=f"https://x/{repo}")]

        items, errors = mf.fetch_watches(
            [("ok/repo", "a"), ("gone/repo", "b"), ("ok/other", "c")], fetch_one
        )
        self.assertEqual([it.title for it in items], ["ok/repo", "ok/other"])
        self.assertEqual(errors, ["gone/repo -> HTTP Error 404: Not Found"])

    def test_seen_dir_suppresses_urls_from_earlier_runs(self) -> None:
        paper = mf.Item(date="2026-12-20", title="Paper", url="https://arxiv.org/abs/1")
        commit = mf.Item(date="2026-12-21", title="Commit", url="https://github.com/c/1")
        none = mock.Mock(return_value=[])
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(mf, "fetch_arxiv", return_value=[paper]),
            mock.patch.object(mf, "fetch_openalex", none),
            mock.patch.object(mf, "fetch_k8s_cves", none),
            mock.patch.object(mf, "fetch_github_releases", return_value=([], [])),
            mock.patch.object(mf, "fetch_github_commits") as commits,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            out = Path(tmp) / "digest.md"
            argv = ["--seen-dir", tmp, "--out", str(out), "--strict"]
            commits.return_value = ([], [])
            self.assertEqual(mf.main(argv), 0)
            papers = Path(tmp) / "digest-papers.md"
            self.assertIn("[Paper](https://arxiv.org/abs/1)", papers.read_text())
            self.assertNotIn("Paper", out.read_text())
            self.assertIn("Releases", (Path(tmp) / "digest-releases.md").read_text())

            commits.return_value = ([commit], [])
            self.assertEqual(mf.main(argv), 0)
            self.assertNotIn("[Paper]", papers.read_text())
            self.assertIn("[Commit](https://github.com/c/1)", out.read_text())
            (seen_file,) = Path(tmp).glob("*.seen")
            self.assertEqual(
                seen_file.read_text().split(),
                ["https://arxiv.org/abs/1", "https://github.com/c/1"],
            )


if __name__ == "__main__":
    unittest.main()
