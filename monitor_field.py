#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prior-art and upstream-drift watcher for the out-of-tree Node API paper and 2027 OSS work.

Queries four public sources concurrently (no API keys required, but GitHub's
search API allows 10 requests a minute without GITHUB_TOKEN and 30 with it, so
set the token to cover every watch) and prints a Markdown digest covering
the last --days days:
  1. arXiv (cs.CR, cs.DC, cs.OS, cs.SE, cs.NI, cs.PF, cs.LO)
  2. OpenAlex scholarly works
  3. New upstream GitHub issues and pull requests matching watched searches
  4. Kubernetes Official CVE JSON feed
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor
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
# GitHub asks clients to keep concurrency low to stay clear of secondary rate limits.
MAX_WORKERS = 8

ARXIV_QUERY = (
    "(cat:cs.CR OR cat:cs.DC OR cat:cs.OS OR cat:cs.SE OR cat:cs.NI OR "
    "cat:cs.PF OR cat:cs.LO) AND ("
    '(all:kubernetes AND (all:admission OR all:"server-side apply" OR '
    'all:crd OR all:apiserver OR all:"control plane" OR all:sandbox OR '
    "all:controller OR all:operator OR all:scheduler OR all:etcd)) OR "
    'all:microvm OR all:firecracker OR all:"kata containers" OR all:kubevirt OR '
    'all:"TLA+" OR (all:"model checking" AND all:"distributed systems"))'
)

OPENALEX_QUERIES = [
    "kubernetes admission server-side apply apiserver",
    "kubernetes microvm sandbox isolation control plane",
    "microvm firecracker kata containers memory accounting colocation",
    "kubernetes controller operator reliability verification model checking",
    "TLA+ specification model checking distributed protocol implementation",
    "kubernetes cluster manager scalability serverless scheduling",
]

# (repository, extra GitHub search terms or "" for the whole repository, label).
# Keep under 30 entries: the search API allows 30 requests a minute.
GITHUB_WATCH_ISSUES: list[tuple[str, str, str]] = [
    ("kubernetes/kubernetes", "MutatingAdmissionPolicy", "Mutating admission policy"),
    ("kubernetes/kubernetes", "label:area/custom-resources", "CRD handling"),
    ("kubernetes/kubernetes", '"server-side apply"', "Server-side apply"),
    ("kubernetes/kubernetes", "podFailurePolicy", "Pod failure policy (KEP-4443)"),
    ("kubernetes/kubernetes", "EndpointSlice in:title", "EndpointSlice reconciliation"),
    ("kubernetes/kubernetes", "kubelet admission in:title", "kubelet pod admission"),
    ("google/cel-go", "", "cel-go"),
    ("kubernetes/enhancements", "label:sig/api-machinery", "SIG API Machinery KEPs"),
    ("kubernetes/enhancements", "label:sig/auth", "SIG Auth KEPs"),
    ("kubernetes/enhancements", "label:sig/node", "SIG Node KEPs"),
    ("kubernetes/enhancements", "KEP-4443", "KEP-4443 Beta graduation"),
    ("kubernetes/kops", "gce in:title", "kOps on GCE"),
    ("kubernetes-sigs/gateway-api", "conformance in:title", "Gateway API conformance"),
    ("kubernetes-sigs/controller-runtime", "envtest", "envtest"),
    ("kubernetes-sigs/agent-sandbox", "microvm", "agent-sandbox microVM backends"),
    (
        "kata-containers/kata-containers",
        "firecracker OR cloud-hypervisor OR microvm",
        "Kata microVM hypervisors",
    ),
    (
        "firecracker-microvm/firecracker",
        "snapshot OR memory OR balloon OR hotplug",
        "Firecracker snapshots and memory",
    ),
    (
        "cloud-hypervisor/cloud-hypervisor",
        "snapshot OR balloon OR hotplug",
        "Cloud Hypervisor snapshots and memory",
    ),
    ("kubernetes-sigs/crdify", "", "crdify (CRD compatibility checks)"),
    ("kubernetes/registry.k8s.io", "", "registry.k8s.io"),
    (
        "gke-labs/gateway-api-reference-implementation",
        "",
        "Gateway API reference implementation (HTTPRedirect)",
    ),
    ("sieve-project/sieve", "", "Sieve controller testing (prior art)"),
    ("tgoodwin/kamera", "", "Kamera controller verification (prior art)"),
    ("anvil-verifier/anvil", "", "Anvil verified controllers (prior art)"),
    ("ai-on-gke/agent-infra-benchmarking", "", "Agent sandbox benchmarking"),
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

    def search(q: str) -> list[Item]:
        params = urllib.parse.urlencode(
            {
                "search": q,
                "filter": f"from_publication_date:{from_date}",
                "sort": "publication_date:desc",
                "per-page": str(limit),
            }
        )
        data = json.loads(http_get(f"https://api.openalex.org/works?{params}"))
        return parse_openalex_json(data, cutoff)

    with ThreadPoolExecutor(MAX_WORKERS) as pool:
        for found in pool.map(search, OPENALEX_QUERIES):
            for item in found:
                seen.setdefault(item.title.lower(), item)
    items = sorted(seen.values(), key=lambda x: x.date, reverse=True)
    return items[:limit]


def parse_github_issues(payload: dict, repo: str, label: str) -> list[Item]:
    out: list[Item] = []
    for issue in payload.get("items", []):
        kind = "PR" if "pull_request" in issue else "Issue"
        title = " ".join((issue.get("title") or "").split())
        out.append(
            Item(
                date=parse_iso_utc(issue["created_at"]).strftime("%Y-%m-%d"),
                title=f"{repo}#{issue['number']}: {title}",
                url=issue["html_url"],
                detail=f"{kind}, {label}",
            )
        )
    return out


def github_json(endpoint: str, params: dict[str, str]) -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = f"https://api.github.com/{endpoint}?{urllib.parse.urlencode(params)}"
    return json.loads(http_get(url, headers=headers))


def fetch_watches(
    watches: Sequence[tuple[str, ...]], fetch_one: Callable[..., list[Item]]
) -> tuple[list[Item], list[str]]:
    """Fetch every watch concurrently; a failing watch becomes an error line."""

    def guarded(watch: tuple[str, ...]) -> tuple[list[Item], str]:
        try:
            return fetch_one(*watch), ""
        except Exception as exc:
            return [], f"{':'.join(watch[:-1])} -> {exc}"

    with ThreadPoolExecutor(MAX_WORKERS) as pool:
        results = list(pool.map(guarded, watches))
    items = [it for found, _ in results for it in found]
    items.sort(key=lambda x: x.date, reverse=True)
    return items, [err for _, err in results if err]


def fetch_github_issues(cutoff: datetime) -> tuple[list[Item], list[str]]:
    """Issues and pull requests created in the window, up to 10 per watch."""
    created = f"created:>={cutoff.strftime('%Y-%m-%d')}"

    def search(repo: str, terms: str, label: str) -> list[Item]:
        params = {
            "q": f"repo:{repo} {terms} {created}",
            "sort": "created",
            "order": "desc",
            "per_page": "10",
        }
        return parse_github_issues(github_json("search/issues", params), repo, label)

    return fetch_watches(GITHUB_WATCH_ISSUES, search)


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


def build_report(
    days: int, limit: int, seen: Collection[str] = ()
) -> tuple[dict[str, str], list[str], int, int]:
    """Return digests by file group ("" is the main file), item URLs, failed and total source counts."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    header = (
        f"# Field & Upstream Monitor Digest\n\n"
        f"- **Generated (UTC):** {now.strftime('%Y-%m-%d %H:%M:%SZ')}\n"
        f"- **Window:** last {days} days (since {cutoff.strftime('%Y-%m-%d')})\n\n"
    )
    sections: dict[str, list[str]] = {}
    urls: list[str] = []
    source_failures = 0

    sources = [
        ("papers", "arXiv Preprints", lambda: (fetch_arxiv(cutoff, limit), [])),
        ("papers", "OpenAlex Scholarly Works", lambda: (fetch_openalex(cutoff, limit), [])),
        ("", "Upstream GitHub Issues and Pull Requests", lambda: fetch_github_issues(cutoff)),
        ("", "Kubernetes Official CVE Feed", lambda: (fetch_k8s_cves(cutoff, limit), [])),
    ]
    with ThreadPoolExecutor(len(sources)) as pool:
        futures = [pool.submit(fn) for _, _, fn in sources]
    for (group, name, _), future in zip(sources, futures):
        group_sections = sections.setdefault(group, [header])
        try:
            items, errs = future.result()
            items = [it for it in items if it.url not in seen]
            urls.extend(it.url for it in items if it.url)
            if errs:
                source_failures += 1
            group_sections.append(render_section(name, items, errs))
        except Exception as exc:
            source_failures += 1
            group_sections.append(render_section(name, [], [str(exc)]))

    reports = {group: "\n".join(parts) for group, parts in sections.items()}
    return reports, urls, source_failures, len(sources)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Monitor arXiv, OpenAlex, upstream GitHub issues and pull requests, and K8s CVEs."
    )
    parser.add_argument(
        "--days", type=int, default=30, help="Lookback window in days (default: 30)"
    )
    parser.add_argument(
        "--max-per-source",
        type=int,
        default=15,
        help="Maximum entries per source (default: 15); the GitHub source instead "
        "keeps up to 10 issues and pull requests per watch",
    )
    parser.add_argument(
        "--seen-dir",
        type=Path,
        default=None,
        help="Skip URLs listed in this directory's *.seen files and record "
        "this run's URLs in <date>.seen",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output Markdown file path (issues, pull requests and CVEs); "
        "papers go to <stem>-papers next to it",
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

    seen: set[str] = set()
    if args.seen_dir is not None:
        args.seen_dir.mkdir(parents=True, exist_ok=True)
        for path in args.seen_dir.glob("*.seen"):
            seen.update(path.read_text(encoding="utf-8").split())
    reports, urls, failures, total = build_report(args.days, args.max_per_source, seen)
    if args.seen_dir is not None:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        # Append: a second run on the same day must not forget the first run's URLs.
        with (args.seen_dir / f"{stamp}.seen").open("a", encoding="utf-8") as f:
            f.writelines(f"{url}\n" for url in urls)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        for group, report in reports.items():
            path = args.out.with_stem(f"{args.out.stem}-{group}") if group else args.out
            path.write_text(report, encoding="utf-8")
            print(f"Wrote {path} ({len(report)} bytes, source_errors={failures})")
    else:
        print("\n".join(reports.values()), end="")

    if args.strict and failures > 0:
        return 1
    return 0 if failures < total else 1


if __name__ == "__main__":
    sys.exit(main())
