#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prior-art and upstream-drift monitor for Kubernetes and microVM work.

Queries four public sources concurrently (no API keys required, though GitHub's
search API allows 10 requests/min without GITHUB_TOKEN and 30/min with it) and
renders Markdown digests covering the last --days days:
  1. arXiv (cs.CR, cs.DC, cs.OS, cs.SE, cs.NI, cs.PF, cs.LO)
  2. OpenAlex scholarly works
  3. Kubernetes Official CVE JSON feed
  4. New upstream GitHub issues and pull requests matching watched searches
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent import futures
import dataclasses
import datetime
import json
import os
import pathlib
import re
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree

USER_AGENT = "extnode-field-monitor/1.0 (mailto:research@example.invalid)"
TIMEOUT_SEC = 20
# GitHub asks clients to keep concurrency low to avoid secondary rate limits.
MAX_WORKERS = 8
MAX_RETRY_WAIT_SEC = 65.0
_DEFAULT_429_WAIT_SEC = 5.0

_ATOM_NS = {"a": "http://www.w3.org/2005/Atom"}
_FETCH_ERRORS = (OSError, ValueError, KeyError, ElementTree.ParseError)
_ARXIV_ID_RE = re.compile(
    r"^https?://(?:"
    r"(?:export\.)?arxiv\.org/(?:abs|pdf)/|"
    r"(?:dx\.)?doi\.org/10\.48550/arxiv\."
    r")(?P<id>[0-9]{4}\.[0-9]{4,5}|[a-z-]+/[0-9]{7})(?:v\d+)?(?:\.pdf)?/?$",
    re.IGNORECASE,
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_COMMENT_FRAGMENT_RE = re.compile(r"^(?:issuecomment|discussion_r)-\d+$")
_COMMENT_SNIPPET_MAX = 120

ARXIV_QUERY = (
    "(cat:cs.CR OR cat:cs.DC OR cat:cs.OS OR cat:cs.SE OR cat:cs.NI OR "
    "cat:cs.PF OR cat:cs.LO) AND ("
    '(all:kubernetes AND (all:admission OR all:"server-side apply" OR '
    'all:crd OR all:apiserver OR all:"control plane" OR all:sandbox OR '
    "all:controller OR all:operator OR all:scheduler OR all:etcd)) OR "
    'all:microvm OR all:firecracker OR all:"kata containers" OR '
    'all:kubevirt OR all:"TLA+" OR '
    '(all:"model checking" AND all:"distributed systems"))'
)

OPENALEX_QUERIES: tuple[str, ...] = (
    "kubernetes admission server-side apply apiserver",
    "kubernetes microvm sandbox isolation control plane",
    "microvm firecracker kata containers memory accounting colocation",
    "kubernetes controller operator reliability verification model checking",
    "TLA+ specification model checking distributed protocol implementation",
    "kubernetes cluster manager scalability serverless scheduling",
)

# (repository, extra GitHub search terms or "" for the whole repository, label).
GITHUB_WATCH_ISSUES: tuple[tuple[str, str, str], ...] = (
    (
        "kubernetes/kubernetes",
        "MutatingAdmissionPolicy",
        "Mutating admission policy",
    ),
    (
        "kubernetes/kubernetes",
        "label:area/custom-resources",
        "CRD handling",
    ),
    (
        "kubernetes/kubernetes",
        '"server-side apply"',
        "Server-side apply",
    ),
    (
        "kubernetes/kubernetes",
        "podFailurePolicy",
        "Pod failure policy (KEP-4443)",
    ),
    (
        "kubernetes/kubernetes",
        "EndpointSlice in:title",
        "EndpointSlice reconciliation",
    ),
    (
        "kubernetes/kubernetes",
        "kubelet admission in:title",
        "kubelet pod admission",
    ),
    ("google/cel-go", "", "cel-go"),
    (
        "kubernetes/enhancements",
        "label:sig/api-machinery",
        "SIG API Machinery KEPs",
    ),
    ("kubernetes/enhancements", "label:sig/auth", "SIG Auth KEPs"),
    ("kubernetes/enhancements", "label:sig/node", "SIG Node KEPs"),
    ("kubernetes/enhancements", "KEP-4443", "KEP-4443 Beta graduation"),
    ("kubernetes/kops", "gce in:title", "kOps on GCE"),
    (
        "kubernetes-sigs/gateway-api",
        "conformance in:title",
        "Gateway API conformance",
    ),
    ("kubernetes-sigs/controller-runtime", "envtest", "envtest"),
    (
        "kubernetes-sigs/agent-sandbox",
        "microvm",
        "agent-sandbox microVM backends",
    ),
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
)

# (repository, issue_number, label) for tracking new comments on pinned threads.
GITHUB_WATCH_THREADS: tuple[tuple[str, int, str], ...] = (
    ("kubernetes/enhancements", 4443, "KEP-4443 Beta graduation"),
    (
        "kubernetes-sigs/agent-sandbox",
        1650,
        "agent-sandbox MicroVM contract",
    ),
)

K8S_CVE_FEED_URL = (
    "https://kubernetes.io/docs/reference/issues-security/"
    "official-cve-feed/index.json"
)


@dataclasses.dataclass(frozen=True)
class Item:
    """Single digest entry from an upstream source."""

    date: str
    title: str
    url: str
    detail: str = ""


def canonical_url(url: str) -> str:
    """Normalize a URL so aliases for the same resource deduplicate cleanly.

    Maps arXiv abs/pdf and 10.48550 DOI URLs (any version) to
    ``https://arxiv.org/abs/<id>``, normalizes DOI URLs to lowercase
    ``https://doi.org/...``, and drops fragments and trailing slashes.
    """
    cleaned = url.strip()
    if not cleaned:
        return ""
    arxiv_match = _ARXIV_ID_RE.match(cleaned)
    if arxiv_match:
        return f"https://arxiv.org/abs/{arxiv_match.group('id').lower()}"
    parts = urllib.parse.urlsplit(cleaned)
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    path = parts.path.rstrip("/")
    if netloc in ("doi.org", "dx.doi.org"):
        scheme = "https"
        netloc = "doi.org"
        path = path.lower()
    fragment = (
        parts.fragment if _COMMENT_FRAGMENT_RE.match(parts.fragment) else ""
    )
    return urllib.parse.urlunsplit(
        (scheme, netloc, path, parts.query, fragment)
    )


def _normalize_title(title: str) -> str:
    """Collapse a title to lowercase ASCII alphanumerics for paper dedup."""
    return _NON_ALNUM_RE.sub(" ", title.lower()).strip()


def _retry_after_sec(exc: urllib.error.HTTPError) -> float | None:
    """Return bounded wait seconds for a rate-limit HTTPError, or None."""
    if exc.code not in (403, 429) or exc.headers is None:
        return None
    retry_after = (exc.headers.get("Retry-After") or "").strip()
    if retry_after.isdigit():
        wait = float(retry_after)
    elif exc.code == 429 or exc.headers.get("X-RateLimit-Remaining") == "0":
        reset = (exc.headers.get("X-RateLimit-Reset") or "").strip()
        if reset.isdigit():
            wait = max(0.0, float(reset) - time.time()) + 1.0
        elif exc.code == 429:
            wait = _DEFAULT_429_WAIT_SEC
        else:
            return None
    else:
        return None
    return wait if wait <= MAX_RETRY_WAIT_SEC else None


def http_get(url: str, headers: Mapping[str, str] | None = None) -> bytes:
    """Fetch a URL, retrying once after sleeping on a bounded rate limit."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SEC) as resp:
                body: bytes = resp.read()
                return body
        except urllib.error.HTTPError as exc:
            wait = _retry_after_sec(exc) if attempt == 0 else None
            if wait is None:
                raise
            exc.close()
            time.sleep(wait)
    raise AssertionError("unreachable")


def parse_iso_utc(raw: str) -> datetime.datetime:
    """Parse an ISO-8601 date or timestamp into a UTC datetime."""
    parsed = datetime.datetime.fromisoformat(raw.strip())
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=datetime.UTC)
    return parsed.astimezone(datetime.UTC)


def parse_arxiv_xml(
    xml_bytes: bytes, cutoff: datetime.datetime
) -> list[Item]:
    """Parse an arXiv Atom feed and keep entries on or after cutoff."""
    root = ElementTree.fromstring(xml_bytes)
    items: list[Item] = []
    for entry in root.findall("a:entry", _ATOM_NS):
        pub_raw = (
            entry.findtext("a:published", default="", namespaces=_ATOM_NS) or ""
        ).strip()
        upd_raw = (
            entry.findtext("a:updated", default="", namespaces=_ATOM_NS) or ""
        ).strip()
        date_raw = pub_raw or upd_raw
        if not date_raw:
            continue
        published_at = parse_iso_utc(date_raw)
        if published_at < cutoff:
            continue
        title = " ".join(
            (
                entry.findtext("a:title", default="", namespaces=_ATOM_NS) or ""
            ).split()
        )
        url = (
            entry.findtext("a:id", default="", namespaces=_ATOM_NS) or ""
        ).strip()
        if url.startswith("http://arxiv.org/"):
            url = "https://" + url.removeprefix("http://")
        authors = [
            " ".join(
                (
                    author.findtext("a:name", default="", namespaces=_ATOM_NS)
                    or ""
                ).split()
            )
            for author in entry.findall("a:author", _ATOM_NS)
        ]
        author_str = ", ".join(authors[:3]) + (
            " et al." if len(authors) > 3 else ""
        )
        categories = [
            cat.attrib.get("term", "")
            for cat in entry.findall("a:category", _ATOM_NS)
            if cat.attrib.get("term")
        ]
        detail = (
            f"{author_str} [{', '.join(categories[:3])}]" if author_str else ""
        )
        items.append(
            Item(
                date=published_at.strftime("%Y-%m-%d"),
                title=title,
                url=url,
                detail=detail,
            )
        )
    items.sort(key=lambda item: item.date, reverse=True)
    return items


def fetch_arxiv(cutoff: datetime.datetime, limit: int) -> list[Item]:
    """Fetch recent arXiv preprints matching ARXIV_QUERY."""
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


def parse_openalex_json(
    payload: Mapping[str, Any], cutoff: datetime.datetime
) -> list[Item]:
    """Parse an OpenAlex works payload and keep works on or after cutoff."""
    items: list[Item] = []
    for work in payload.get("results", []):
        pub_raw = work.get("publication_date") or ""
        if not pub_raw:
            continue
        published_at = parse_iso_utc(pub_raw)
        if published_at < cutoff:
            continue
        title = " ".join((work.get("display_name") or "").split())
        if not title:
            continue
        primary = work.get("primary_location") or {}
        url = (
            work.get("doi")
            or primary.get("landing_page_url")
            or work.get("id")
            or ""
        )
        source = (primary.get("source") or {}).get("display_name") or ""
        authorships = work.get("authorships", [])
        authors = [
            name
            for entry in authorships[:3]
            if (name := (entry.get("author") or {}).get("display_name") or "")
        ]
        author_str = ", ".join(authors) + (
            " et al." if len(authorships) > 3 else ""
        )
        detail = " | ".join(part for part in (author_str, source) if part)
        items.append(
            Item(
                date=published_at.strftime("%Y-%m-%d"),
                title=title,
                url=url,
                detail=detail,
            )
        )
    return items


def fetch_watches[T](
    watches: Sequence[T],
    fetch_one: Callable[[T], list[Item]],
    describe: Callable[[T], str],
    *,
    max_workers: int = MAX_WORKERS,
) -> tuple[list[Item], list[str]]:
    """Fetch watches concurrently, isolating errors and deduplicating URLs."""

    def guarded(watch: T) -> tuple[list[Item], str]:
        try:
            return fetch_one(watch), ""
        except _FETCH_ERRORS as exc:
            return [], f"{describe(watch)} -> {exc}"

    with futures.ThreadPoolExecutor(max_workers) as pool:
        results = list(pool.map(guarded, watches))

    deduped: list[Item] = []
    seen_urls: set[str] = set()
    for found, _ in results:
        for item in found:
            key = canonical_url(item.url)
            if key and key in seen_urls:
                continue
            if key:
                seen_urls.add(key)
            deduped.append(item)
    deduped.sort(key=lambda item: item.date, reverse=True)
    return deduped, [err for _, err in results if err]


def fetch_openalex(
    cutoff: datetime.datetime, limit: int
) -> tuple[list[Item], list[str]]:
    """Fetch recent OpenAlex works across OPENALEX_QUERIES."""
    from_date = cutoff.strftime("%Y-%m-%d")

    def search(query: str) -> list[Item]:
        params = urllib.parse.urlencode(
            {
                "search": query,
                "filter": f"from_publication_date:{from_date}",
                "sort": "relevance_score:desc",
                "per-page": str(limit),
            }
        )
        data = json.loads(http_get(f"https://api.openalex.org/works?{params}"))
        return parse_openalex_json(data, cutoff)

    items, errors = fetch_watches(
        OPENALEX_QUERIES, search, lambda q: q, max_workers=2
    )
    unique_by_title: list[Item] = []
    seen_titles: set[str] = set()
    for item in items:
        title_key = _normalize_title(item.title)
        if title_key in seen_titles:
            continue
        seen_titles.add(title_key)
        unique_by_title.append(item)
    return unique_by_title[:limit], errors


def parse_github_issues(
    payload: Mapping[str, Any], repo: str, label: str
) -> list[Item]:
    """Parse a GitHub search/issues payload into digest items."""
    items: list[Item] = []
    for issue in payload.get("items", []):
        kind = "PR" if "pull_request" in issue else "Issue"
        title = " ".join((issue.get("title") or "").split())
        items.append(
            Item(
                date=parse_iso_utc(issue["created_at"]).strftime("%Y-%m-%d"),
                title=f"{repo}#{issue['number']}: {title}",
                url=issue["html_url"],
                detail=f"{kind}, {label}",
            )
        )
    return items


def github_json(endpoint: str, params: Mapping[str, str]) -> Any:
    """Call a GitHub REST endpoint and return the parsed JSON payload."""
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    query = urllib.parse.urlencode(params)
    url = f"https://api.github.com/{endpoint}?{query}"
    return json.loads(http_get(url, headers=headers))


def fetch_github_issues(
    cutoff: datetime.datetime,
) -> tuple[list[Item], list[str]]:
    """Fetch issues and pull requests created on or after cutoff."""
    created = f"created:>={cutoff.strftime('%Y-%m-%d')}"

    def search(watch: tuple[str, str, str]) -> list[Item]:
        repo, terms, label = watch
        parts = (f"repo:{repo}", terms, created)
        query = " ".join(part for part in parts if part)
        params = {
            "q": query,
            "sort": "created",
            "order": "desc",
            "per_page": "10",
        }
        data = github_json("search/issues", params)
        return parse_github_issues(data, repo, label)

    def describe(watch: tuple[str, str, str]) -> str:
        repo, terms, _ = watch
        return f"{repo}:{terms}" if terms else repo

    return fetch_watches(GITHUB_WATCH_ISSUES, search, describe)


def parse_github_comments(
    comments: Sequence[Mapping[str, Any]],
    repo: str,
    number: int,
    label: str,
    cutoff: datetime.datetime,
) -> list[Item]:
    """Parse GitHub issue comments and keep those created on or after cutoff."""
    items: list[Item] = []
    for comment in comments:
        created_at = parse_iso_utc(comment["created_at"])
        if created_at < cutoff:
            continue
        author = (comment.get("user") or {}).get("login") or "unknown"
        lines = [
            line.strip()
            for line in (comment.get("body") or "").splitlines()
            if line.strip()
        ]
        snippet = " ".join(lines[0].split()) if lines else "(no text)"
        if len(snippet) > _COMMENT_SNIPPET_MAX:
            snippet = snippet[: _COMMENT_SNIPPET_MAX - 3].rstrip() + "..."
        items.append(
            Item(
                date=created_at.strftime("%Y-%m-%d"),
                title=f"{repo}#{number} (@{author}): {snippet}",
                url=comment["html_url"],
                detail=f"Comment, {label}",
            )
        )
    items.sort(key=lambda item: item.date, reverse=True)
    return items


def fetch_github_thread_comments(
    cutoff: datetime.datetime,
) -> tuple[list[Item], list[str]]:
    """Fetch new comments on pinned GitHub threads in GITHUB_WATCH_THREADS."""
    since = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    def fetch_thread(watch: tuple[str, int, str]) -> list[Item]:
        repo, number, label = watch
        data = github_json(
            f"repos/{repo}/issues/{number}/comments",
            {"since": since, "per_page": "100"},
        )
        return parse_github_comments(data, repo, number, label, cutoff)[:10]

    def describe(watch: tuple[str, int, str]) -> str:
        repo, number, _ = watch
        return f"{repo}#{number}"

    return fetch_watches(GITHUB_WATCH_THREADS, fetch_thread, describe)


def parse_k8s_cves(
    payload: Mapping[str, Any], cutoff: datetime.datetime
) -> list[Item]:
    """Parse the official Kubernetes CVE feed and keep entries after cutoff."""
    items: list[Item] = []
    for entry in payload.get("items", []):
        pub_raw = entry.get("date_published") or ""
        if not pub_raw:
            continue
        published_at = parse_iso_utc(pub_raw)
        if published_at < cutoff:
            continue
        cve_id = (entry.get("id") or "CVE").strip()
        summary = " ".join((entry.get("summary") or "").split())
        url = (entry.get("url") or entry.get("external_url") or "").strip()
        items.append(
            Item(
                date=published_at.strftime("%Y-%m-%d"),
                title=f"{cve_id}: {summary}",
                url=url,
            )
        )
    items.sort(key=lambda item: item.date, reverse=True)
    return items


def fetch_k8s_cves(cutoff: datetime.datetime, limit: int) -> list[Item]:
    """Fetch recent entries from the Kubernetes official CVE JSON feed."""
    data = json.loads(http_get(K8S_CVE_FEED_URL))
    return parse_k8s_cves(data, cutoff)[:limit]


def render_section(
    heading: str,
    items: Sequence[Item],
    errors: Sequence[str] = (),
) -> str:
    """Render one Markdown digest section with optional error lines."""
    lines = [f"## {heading} ({len(items)})", ""]
    for err in errors:
        lines.append(f"- **[ERROR]** `{err}`")
    if not items:
        lines.append("- None in window.")
    else:
        for item in items:
            suffix = f" ({item.detail})" if item.detail else ""
            if item.url:
                lines.append(
                    f"- **{item.date}:** [{item.title}]({item.url}){suffix}"
                )
            else:
                lines.append(f"- **{item.date}:** {item.title}{suffix}")
    lines.append("")
    return "\n".join(lines)


def build_report(
    days: int,
    limit: int,
    seen: Collection[str] = (),
) -> tuple[dict[str, str], list[str], int, int]:
    """Fetch all sources concurrently and render deduplicated digest groups.

    Args:
        days: Lookback window in days.
        limit: Maximum entries for arXiv, OpenAlex, and CVE sources.
        seen: Previously reviewed URLs (raw or canonical) to suppress.

    Returns:
        Tuple of (reports_by_group, new_canonical_urls, failed_sources,
        total_sources). Group ``""`` is the main digest file.
    """
    now = datetime.datetime.now(datetime.UTC)
    cutoff = now - datetime.timedelta(days=days)
    header = (
        "# Field & Upstream Monitor Digest\n\n"
        f"- **Generated (UTC):** {now.strftime('%Y-%m-%d %H:%M:%SZ')}\n"
        f"- **Window:** last {days} days "
        f"(since {cutoff.strftime('%Y-%m-%d')})\n\n"
    )
    sections: dict[str, list[str]] = {}
    seen_urls = {
        key for url in seen if (key := canonical_url(url))
    }
    seen_paper_titles: set[str] = set()
    new_urls: list[str] = []
    source_failures = 0

    # Order sets dedup priority: arXiv over OpenAlex; CVEs over GitHub issues.
    sources: list[
        tuple[str, str, Callable[[], tuple[list[Item], list[str]]]]
    ] = [
        ("papers", "arXiv Preprints", lambda: (fetch_arxiv(cutoff, limit), [])),
        (
            "papers",
            "OpenAlex Scholarly Works",
            lambda: fetch_openalex(cutoff, limit),
        ),
        (
            "",
            "Kubernetes Official CVE Feed",
            lambda: (fetch_k8s_cves(cutoff, limit), []),
        ),
        (
            "",
            "Watched GitHub Thread Comments",
            lambda: fetch_github_thread_comments(cutoff),
        ),
        (
            "",
            "Upstream GitHub Issues and Pull Requests",
            lambda: fetch_github_issues(cutoff),
        ),
    ]
    with futures.ThreadPoolExecutor(len(sources)) as pool:
        pending = [pool.submit(fetch) for _, _, fetch in sources]

    for (group, name, _), future in zip(sources, pending, strict=True):
        group_sections = sections.setdefault(group, [header])
        try:
            items, errs = future.result()
        except _FETCH_ERRORS as exc:
            source_failures += 1
            group_sections.append(render_section(name, (), (str(exc),)))
            continue

        kept: list[Item] = []
        for item in items:
            url_key = canonical_url(item.url)
            title_key = (
                _normalize_title(item.title) if group == "papers" else ""
            )
            if url_key and url_key in seen_urls:
                if title_key:
                    seen_paper_titles.add(title_key)
                continue
            if title_key and title_key in seen_paper_titles:
                if url_key:
                    seen_urls.add(url_key)
                    new_urls.append(url_key)
                continue
            if url_key:
                seen_urls.add(url_key)
                new_urls.append(url_key)
            if title_key:
                seen_paper_titles.add(title_key)
            kept.append(item)

        if errs:
            source_failures += 1
        group_sections.append(render_section(name, kept, errs))

    reports = {group: "\n".join(parts) for group, parts in sections.items()}
    return reports, new_urls, source_failures, len(sources)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description=(
            "Monitor arXiv, OpenAlex, upstream GitHub issues and pull "
            "requests, and K8s CVEs."
        )
    )
    parser.add_argument(
        "--days",
        type=int,
        default=30,
        help="Lookback window in days (default: 30)",
    )
    parser.add_argument(
        "--max-per-source",
        type=int,
        default=15,
        help=(
            "Maximum entries per source (default: 15); the GitHub source "
            "instead keeps up to 10 issues and pull requests per watch"
        ),
    )
    parser.add_argument(
        "--seen-dir",
        type=pathlib.Path,
        default=None,
        help=(
            "Skip URLs listed in this directory's *.seen files and record "
            "this run's canonical URLs in <date>.seen"
        ),
    )
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help=(
            "Optional output Markdown file path (issues, pull requests and "
            "CVEs); papers go to <stem>-papers next to it"
        ),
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
        for seen_path in args.seen_dir.glob("*.seen"):
            seen.update(seen_path.read_text(encoding="utf-8").split())

    reports, urls, failures, total = build_report(
        args.days, args.max_per_source, seen
    )
    if args.seen_dir is not None:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")
        # Append so a second run on the same day keeps the first run's URLs.
        with (args.seen_dir / f"{stamp}.seen").open(
            "a", encoding="utf-8"
        ) as seen_file:
            seen_file.writelines(f"{url}\n" for url in urls)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        for group, report in reports.items():
            out_path = (
                args.out.with_stem(f"{args.out.stem}-{group}")
                if group
                else args.out
            )
            out_path.write_text(report, encoding="utf-8")
            print(
                f"Wrote {out_path} ({len(report)} bytes, "
                f"source_errors={failures})"
            )
    else:
        print("\n".join(reports.values()), end="")

    if args.strict and failures > 0:
        return 1
    return 0 if failures < total else 1


if __name__ == "__main__":
    sys.exit(main())
