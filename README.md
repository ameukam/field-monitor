# field-monitor

Stdlib-only monitor tracking new research papers, upstream Kubernetes/`cel-go` commits on watched control-plane paths, and Kubernetes CVEs.

## Local usage

```bash
uv run ./monitor_field.py --days 30
uv run ./monitor_field.py --days 30 --out digests/latest.md
GITHUB_TOKEN=... uv run ./monitor_field.py --days 14 --strict
```

## Automation

`.github/workflows/monitor.yml` runs every Monday at `08:00 UTC` (and on manual `workflow_dispatch`), validates unit tests, writes the digest to the workflow summary and artifact storage, and opens a `digest`-labeled GitHub Issue.

## License

Proprietary (All Rights Reserved): see [LICENSE](LICENSE).
