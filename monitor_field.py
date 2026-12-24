#!/usr/bin/env python3
"""Monthly prior-art and upstream-drift watcher for the out-of-tree Node API paper.

Queries four public sources (no API keys required; optional GITHUB_TOKEN raises
GitHub's rate limit) and prints a Markdown digest covering the last --days days:
  1. arXiv (cs.CR, cs.DC, cs.OS, cs.SE)
  2. OpenAlex scholarly works
  3. Upstream GitHub commits on the exact Kubernetes / cel-go / KEP paths cited
  4. Kubernetes Official CVE JSON feed
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

USER_AGENT = "extnode-field-monitor/1.0 (mailto:research@example.invalid)"
TIMEOUT_SEC = 20

ARXIV_QUERY = (
    "(cat:cs.CR OR cat:cs.DC OR cat:cs.OS OR cat:cs.SE) AND "
    'all:kubernetes AND (all:admission OR all:"server-side apply" OR '
    'all:crd OR all:apiserver OR all:"control plane" OR '
    "all:sandbox OR all:microvm)"
)

OPENALEX_QUERIES = [
    "kubernetes admission server-side apply apiserver",
    "kubernetes microvm sandbox isolation control plane",
]

GITHUB_WATCH_PATHS: list[tuple[str, str, str]] = [
    (
        "kubernetes/kubernetes",
        "staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/mutating",
        "MAP json_patch.go & dispatcher.go (Defects #3, #6)",
    ),
    (
        "kubernetes/kubernetes",
        "staging/src/k8s.io/apiextensions-apiserver/pkg/apiserver/customresource_handler.go",
        "CRD Protobuf panic & wrong-kind bypass (Defects #1, #2)",
    ),
    (
        "kubernetes/kubernetes",
        "pkg/registry/core/node/strategy.go",
        "core/v1.Node strategy & dropDisabledFields (Defect #4)",
    ),
    (
        "kubernetes/kubernetes",
        "staging/src/k8s.io/apimachinery/pkg/api/resource",
        "ParseQuantity longitudinal tracking",
    ),
    (
        "google/cel-go",
        "common/types/list.go",
        "MaybeSliceList .slice()/.reverse() (Defect #5)",
    ),
    (
        "google/cel-go",
        "ext",
        "CEL ext (.distinct() quadratic cost)",
    ),
    (
        "google/cel-go",
        "interpreter/runtimecost.go",
        "CostTracker longitudinal tracking",
    ),
    (
        "kubernetes/enhancements",
        "keps/sig-api-machinery",
        "SIG API Machinery KEPs (KEP-5793, CBOR, WatchList)",
    ),
    (
        "kubernetes/enhancements",
        "keps/sig-auth",
        "SIG Auth KEPs (NodeAuthorizer, admission)",
    ),
    (
        "kubernetes/enhancements",
        "keps/sig-node",
        "SIG Node KEPs (KEP-5683, userns, sandboxes)",
    ),
]

K8S_CVE_FEED_URL = (
    "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"
)


@dataclass(frozen=True)
class Item:
    date: str
    title: str
    url: str
    detail: str = ""


def http_get(url: str, headers: dict[str, str] | None = None) -> bytes:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT_SEC) as resp:
        return resp.read()


def parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if len(cleaned) == 10:
        return datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_arxiv_xml(xml_bytes: bytes, cutoff: datetime) -> list[Item]:
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(xml_bytes)
    out: list[Item] = []
    for entry in root.findall("a:entry", ns):
        pub_raw = (entry.findtext("a:published", default="", namespaces=ns) or "").strip()
        upd_raw = (entry.findtext("a:updated", default="", namespaces=ns) or "").strip()
        date_raw = pub_raw or upd_raw
        if not date_raw:
            continue
        dt = parse_iso_utc(date_raw)
        if dt < cutoff:
            continue
        title = " ".join(
            (entry.findtext("a:title", default="", namespaces=ns) or "").split()
        )
        url = (entry.findtext("a:id", default="", namespaces=ns) or "").strip()
        authors = [
            " ".join((a.findtext("a:name", default="", namespaces=ns) or "").split())
            for a in entry.findall("a:author", ns)
        ]
        author_str = ", ".join(authors[:3]) + (" et al." if len(authors) > 3 else "")
        cats = [
            c.attrib.get("term", "")
            for c in entry.findall("a:category", ns)
            if c.attrib.get("term")
        ]
        detail = f"{author_str} [{', '.join(cats[:3])}]" if author_str else ""
        out.append(Item(date=dt.strftime("%Y-%m-%d"), title=title, url=url, detail=detail))
    out.sort(key=lambda x: x.date, reverse=True)
    return out


def fetch_arxiv(cutoff: datetime, limit: int) -> list[Item]:
    params = urllib.parse.urlencode(
        {
            "search_query": ARXIV_QUERY,
            "sortBy": "submittedDate",
            "sortOrder": "descending",
            "max_results": str(max(limit * 3, 40)),
        }
    )
    raw = http_get(f"https://export.arxiv.org/api/query?{params}")
    return parse_arxiv_xml(raw, cutoff)[:limit]


def parse_openalex_json(payload: dict, cutoff: datetime) -> list[Item]:
    out: list[Item] = []
    for work in payload.get("results", []):
        pub = work.get("publication_date") or ""
        if not pub:
            continue
        dt = parse_iso_utc(pub)
        if dt < cutoff:
            continue
        title = " ".join((work.get("display_name") or "").split())
        if not title:
            continue
        url = (
            work.get("doi")
            or (work.get("primary_location") or {}).get("landing_page_url")
            or work.get("id")
            or ""
        )
        source = ((work.get("primary_location") or {}).get("source") or {}).get(
            "display_name"
        ) or ""
        authors = [
            ((a.get("author") or {}).get("display_name") or "")
            for a in work.get("authorships", [])[:3]
        ]
        authors = [a for a in authors if a]
        author_str = ", ".join(authors) + (
            " et al." if len(work.get("authorships", [])) > 3 else ""
        )
        detail_parts = [p for p in (author_str, source) if p]
        out.append(
            Item(
                date=dt.strftime("%Y-%m-%d"),
                title=title,
                url=url,
                detail=" | ".join(detail_parts),
            )
        )
    return out


def fetch_openalex(cutoff: datetime, limit: int) -> list[Item]:
    seen: dict[str, Item] = {}
    from_date = cutoff.strftime("%Y-%m-%d")
    for q in OPENALEX_QUERIES:
        params = urllib.parse.urlencode(
            {
                "search": q,
                "filter": f"from_publication_date:{from_date}",
                "sort": "publication_date:desc",
                "per-page": str(limit),
            }
        )
        data = json.loads(http_get(f"https://api.openalex.org/works?{params}"))
        for item in parse_openalex_json(data, cutoff):
            key = item.title.lower()
            if key not in seen:
                seen[key] = item
    items = sorted(seen.values(), key=lambda x: x.date, reverse=True)
    return items[:limit]


def parse_github_commits(
    commits: list[dict], repo: str, label: str
) -> list[Item]:
    out: list[Item] = []
    for c in commits:
        sha = (c.get("sha") or "")[:10]
        commit_obj = c.get("commit") or {}
        date_raw = ((commit_obj.get("committer") or {}).get("date") or "") or (
            (commit_obj.get("author") or {}).get("date") or ""
        )
        date_str = parse_iso_utc(date_raw).strftime("%Y-%m-%d") if date_raw else "unknown"
        subject = (commit_obj.get("message") or "").splitlines()[0].strip()
        url = c.get("html_url") or f"https://github.com/{repo}/commit/{sha}"
        out.append(
            Item(
                date=date_str,
                title=f"{repo}@{sha}: {subject}",
                url=url,
                detail=label,
            )
        )
    return out


def fetch_github(cutoff: datetime, limit: int) -> tuple[list[Item], list[str]]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    since = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    items: list[Item] = []
    errors: list[str] = []
    for repo, path, label in GITHUB_WATCH_PATHS:
        params = urllib.parse.urlencode(
            {"path": path, "since": since, "per_page": "5"}
        )
        url = f"https://api.github.com/repos/{repo}/commits?{params}"
        try:
            data = json.loads(http_get(url, headers=headers))
            if isinstance(data, list):
                items.extend(parse_github_commits(data, repo, label))
        except urllib.error.HTTPError as exc:
            errors.append(f"{repo}:{path} -> HTTP {exc.code} {exc.reason}")
            if exc.code == 403:
                break
        except Exception as exc:
            errors.append(f"{repo}:{path} -> {exc}")
    items.sort(key=lambda x: x.date, reverse=True)
    return items[:limit], errors


def parse_k8s_cves(payload: dict, cutoff: datetime) -> list[Item]:
    out: list[Item] = []
    for entry in payload.get("items", []):
        pub = entry.get("date_published") or ""
        if not pub:
            continue
        dt = parse_iso_utc(pub)
        if dt < cutoff:
            continue
        cve_id = (entry.get("id") or "CVE").strip()
        summary = " ".join((entry.get("summary") or "").split())
        url = (entry.get("url") or entry.get("external_url") or "").strip()
        out.append(
            Item(
                date=dt.strftime("%Y-%m-%d"),
                title=f"{cve_id}: {summary}",
                url=url,
            )
        )
    out.sort(key=lambda x: x.date, reverse=True)
    return out


def fetch_k8s_cves(cutoff: datetime, limit: int) -> list[Item]:
    data = json.loads(http_get(K8S_CVE_FEED_URL))
    return parse_k8s_cves(data, cutoff)[:limit]


def render_section(heading: str, items: list[Item], errors: list[str] | None = None) -> str:
    lines = [f"## {heading} ({len(items)})", ""]
    if errors:
        for err in errors:
            lines.append(f"- **[ERROR]** `{err}`")
    if not items:
        lines.append("- None in window.")
    else:
        for it in items:
            suffix = f" ({it.detail})" if it.detail else ""
            if it.url:
                lines.append(f"- **{it.date}:** [{it.title}]({it.url}){suffix}")
            else:
                lines.append(f"- **{it.date}:** {it.title}{suffix}")
    lines.append("")
    return "\n".join(lines)


def build_report(days: int, limit: int) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    header = (
        f"# Field & Upstream Monitor Digest\n\n"
        f"- **Generated (UTC):** {now.strftime('%Y-%m-%d %H:%M:%SZ')}\n"
        f"- **Window:** last {days} days (since {cutoff.strftime('%Y-%m-%d')})\n\n"
    )
    sections: list[str] = [header]
    source_failures = 0

    for name, fn in [
        ("1. arXiv Preprints (cs.CR / cs.DC / cs.OS / cs.SE)", lambda: (fetch_arxiv(cutoff, limit), [])),
        ("2. OpenAlex Scholarly Works", lambda: (fetch_openalex(cutoff, limit), [])),
        ("3. Upstream GitHub Commits (Cited v1.38 / cel-go / KEP Paths)", lambda: fetch_github(cutoff, limit)),
        ("4. Kubernetes Official CVE Feed", lambda: (fetch_k8s_cves(cutoff, limit), [])),
    ]:
        try:
            items, errs = fn()
            if errs:
                source_failures += 1
            sections.append(render_section(name, items, errs))
        except Exception as exc:
            source_failures += 1
            sections.append(render_section(name, [], [str(exc)]))

    return "\n".join(sections), source_failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Monitor arXiv, OpenAlex, upstream Kubernetes/cel-go paths, and K8s CVEs."
    )
    parser.add_argument(
        "--days", type=int, default=30, help="Lookback window in days (default: 30)"
    )
    parser.add_argument(
        "--max-per-source",
        type=int,
        default=15,
        help="Maximum entries per source (default: 15)",
    )
    parser.add_argument(
        "--out", type=Path, default=None, help="Optional output Markdown file path"
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any upstream source returned an error",
    )
    args = parser.parse_args(argv)
    if args.days < 1:
        parser.error("--days must be >= 1")
    if args.max_per_source < 1:
        parser.error("--max-per-source must be >= 1")

    report, failures = build_report(args.days, args.max_per_source)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"Wrote {args.out} ({len(report)} bytes, source_errors={failures})")
    else:
        print(report, end="")

    if args.strict and failures > 0:
        return 1
    return 0 if failures < 4 else 1


if __name__ == "__main__":
    sys.exit(main())
