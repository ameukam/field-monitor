# field-monitor

Stdlib-only monitor tracking new research papers, upstream commits and releases on watched repositories (Kubernetes, `cel-go`, kOps, microVM runtimes, controller verification tools), and Kubernetes CVEs. Sources are fetched concurrently.

## Local usage

The script runs under [uv](https://docs.astral.sh/uv/) (inline script metadata, no dependencies):

```bash
./monitor_field.py --days 30
./monitor_field.py --days 30 --out digest.md
GITHUB_TOKEN=... ./monitor_field.py --days 14 --strict
uv run -m unittest -v monitor_field_test
```

`--seen-dir DIR` skips every URL already listed in `DIR/*.seen` and records the URLs of the current run there.

## Automation

`.github/workflows/monitor.yml` runs every Monday at `08:00 UTC` (and on manual `workflow_dispatch`), validates unit tests, writes the digest to the workflow summary and artifact storage, and opens a `digest`-labeled pull request adding `digests/<date>.md`. Review it like any change: delete the lines you reject, add what is missing, merge to keep the rest. The accompanying `digests/<date>.seen` file keeps reviewed URLs out of later digests.

Opening pull requests from the workflow requires the repository setting *Settings > Actions > General > Allow GitHub Actions to create and approve pull requests*.

## License

Proprietary (All Rights Reserved): see [LICENSE](LICENSE).
