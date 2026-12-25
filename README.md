# field-monitor

Stdlib-only monitor tracking new arXiv preprints, new comments on pinned GitHub threads, new upstream issues and pull requests matching watched searches (Kubernetes, `cel-go`, kOps, agent sandboxes, microVM runtimes, controller verification tools), and Kubernetes CVEs. Sources are fetched concurrently. Set `GITHUB_TOKEN`: GitHub's search API allows 10 requests a minute without it, fewer than the watch list needs.

## Local usage

The script runs under [uv](https://docs.astral.sh/uv/) (inline script metadata, no dependencies):

```bash
./monitor_field.py --days 30
./monitor_field.py --days 30 --out digest.md
GITHUB_TOKEN=... ./monitor_field.py --days 14 --strict
uv run -m unittest -v monitor_field_test
```

`--out digest.md` (issues, pull requests, CVEs) also writes `digest-papers.md`. `--seen-dir DIR` skips every URL already listed in `DIR/*.seen` and records the URLs of the current run there.

## Automation

`.github/workflows/monitor.yml` runs every Monday at `08:00 UTC` (and on manual `workflow_dispatch`), validates unit tests, writes the digest to the workflow summary and artifact storage, and opens a `digest`-labeled pull request adding `digests/<date>.md` (issues, pull requests, CVEs) and `digests/<date>-papers.md`. A failing watch stays in the digest as an `[ERROR]` line and fails the run only after the pull request is open. Review it like any change: delete the lines you reject, add what is missing, merge to keep the rest. The accompanying `digests/<date>.seen` file keeps reviewed URLs out of later digests.

Opening pull requests from the workflow requires the repository setting *Settings > Actions > General > Allow GitHub Actions to create and approve pull requests*.

## License

Proprietary (All Rights Reserved): see [LICENSE](LICENSE).
