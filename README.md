# pypi-supply-chain-hunter

Org-wide GitHub hunter for trojanized PyPI packages — scans manifests, lockfiles, git history, and workflows for supply chain IOCs.

## Background

In May 2026, threat actor **TeamPCP (UNC6780)** published malicious versions of the `durabletask` Python package (1.4.1–1.4.3) as wave four of the **Mini Shai-Hulud** supply chain campaign. The packages exfiltrated cloud credentials (AWS, GCP, Azure, K8s service account tokens) on import, using a two-stage payload architecture: a stage-1 dropper in `__init__.py` fetching a `rope.pyz` zipapp from an attacker-controlled host.

This script hunts for evidence of that compromise class across any GitHub org or user's repositories. The IOC arrays are designed to be swapped out for future campaigns of the same class.

## What It Scans

For each repository, the script runs five independent checks:

| Check | What it looks for |
|-------|-------------------|
| **(a) Manifest pin** | `durabletask==1.4.1/1.4.2/1.4.3` in `requirements*.txt`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, and similar |
| **(b) Network IOC** | C2 domains and IPs anywhere in source, config, or docs |
| **(c) Git history** | Commits within the campaign window that touched a manifest containing the bad pin |
| **(d) Workflow egress** | GitHub Actions workflow files referencing known-bad domains or IPs |
| **(e) Payload hash** | SHA-256 of every file matched against known-bad wheel, sdist, and payload hashes |

All hits are written to `HITS.tsv` and summarised in `SUMMARY.md`. Repos are shallow-cloned and deleted after scanning — no persistent local footprint.

## Requirements

- [`gh`](https://cli.github.com/) — authenticated (`gh auth login`)
- `git`
- `grep`
- `jq`
- `sha256sum` (Linux) or `shasum` (macOS) — for payload hash scan; gracefully disabled if absent

## Usage

```bash
# Interactive — prompts for owner and scan mode
./hunt_trojanized_pypi_github.sh

# Scan all repos for a GitHub org or user
./hunt_trojanized_pypi_github.sh <owner> --all

# Scan a single repo
./hunt_trojanized_pypi_github.sh <owner> <repo>

# Scan repos whose names contain any of the given substrings
./hunt_trojanized_pypi_github.sh <owner> --filter "api,backend,infra"

# Keep clones on disk after scanning (for manual inspection)
./hunt_trojanized_pypi_github.sh <owner> --all --keep-clones
```

`<owner>` can be a GitHub organisation or a personal account — the script auto-detects.

## Output

Each run creates a timestamped output directory: `./_hunt_<owner>_<YYYYMMDDTHHMMSSZ>/`

```
_hunt_myorg_20260526T120000Z/
├── SUMMARY.md   # Human-readable findings
├── HITS.tsv     # Tab-separated hit table (repo / category / file / line / evidence)
└── run.log      # Per-repo clone and scan log
```

`HITS.tsv` schema:

| Column | Description |
|--------|-------------|
| `repo` | `owner/repo` |
| `category` | `manifest-pin`, `network-ioc`, `git-history`, `workflow-egress`, `hash-match` |
| `file` | Relative path within the repo |
| `line` | Line number (or `-` for git-history / hash hits) |
| `evidence` | Matched text or `SHA256=<hash>` |

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No hits |
| `1` | One or more hits — review `HITS.tsv` |
| `2` | Prerequisite or argument error |
| `3` | Aborted at confirmation prompt |

## IOC Coverage (durabletask / TeamPCP wave, May 2026)

### Package versions
- `durabletask` 1.4.1, 1.4.2, 1.4.3

### SHA-256 hashes

| Hash | Artifact |
|------|----------|
| `069ac1dc7f7649b76bc72a11ac700f373804bfd81dab7e561157b703999f44ce` | `rope.pyz` stage-2 payload |
| `3de04fe2a76262743ed089efa7115f4508619838e77d60b9a1aab8b20d2cc8bf` | durabletask-1.4.1.tar.gz (sdist) |
| `85f54c089d78ebfb101454ec934c767065a342a43c9ee1beac8430cdd3b2086f` | durabletask-1.4.2.tar.gz (sdist) |
| `c0b094e46842260936d4b97ce63e4539b99a3eae48b736798c700217c52569dc` | durabletask-1.4.3.tar.gz (sdist) |
| `7d80b3ef74ad7992b93c31966962612e4e2ceb93e7727cdbd1d2a9af47d44ba8` | durabletask-1.4.1-py3-none-any.whl |
| `aeaf583e20347bf850e2fabdcd6f4982996ba023f8c2cd56bbd299cfd56516f5` | durabletask-1.4.2-py3-none-any.whl |
| `877ff2531a63393c4cb9c3c86908b62d9c4fc3db971bc231c48537faae6cb3ec` | durabletask-1.4.3-py3-none-any.whl |

### Network IOCs

| Indicator | Role |
|-----------|------|
| `t.m-kosche.com` / `m-kosche.com` | C2 / exfil (Wiz) |
| `check.git-service.com` / `git-service.com` | Stage-2 payload host (SafeDep) |
| `83.142.209.194`, `83.142.209.11`, `83.142.209.203` | C2 IP cluster |
| `160.119.64.3` | Stage-2 host IP |
| `185.95.159.32` | Exfil IP |
| `FIRESCALE` | GitHub commit-search dead-drop keyword used by stage-2 for C2 rotation |

IOC sources: Wiz, SafeDep, Endor Labs, StepSecurity, Upwind, Phoenix Security (May 2026).

## Adapting for a New Campaign

Edit the IOC block near the top of the script:

```bash
# 1. Update the package regex
PKG_REGEX='mypackage[[:space:]]*([=<>~!]=?|@)[[:space:]]*"?1\.2\.[012]"?'

# 2. Update network IOCs
NET_REGEX='evil\.example\.com|1\.2\.3\.4'

# 3. Update payload hashes (one per line)
HASH_IOCS=(
  'aabbcc...'
)

# 4. Update the git-history time window
WINDOW_SINCE='2026-06-01'
WINDOW_UNTIL='2026-06-15'
```

No other changes are needed.

## Triage Guidance

Any `manifest-pin` or `hash-match` hit is an **incident-class event**. Treat it as a confirmed compromise until proven otherwise:

1. Isolate the affected system and revoke all cloud credentials active during the window.
2. Check for persistence artifacts: `/usr/bin/pgmonitor.py`, `pgsql-monitor.service`, `~/.cache/.sys-update-check`.
3. Review outbound connections to the network IOC set in your EDR/SIEM for the campaign window (2026-05-19 onwards).
4. Follow your IR playbook for cloud credential exfiltration.

`network-ioc`, `git-history`, and `workflow-egress` hits require investigation but may have innocent explanations (documentation, test fixtures, reverted commits).

## Intelligence Gaps

- No public YARA or Sigma rules have been published for this campaign as of 2026-05-26.
- The attacker's PyPI account name has not been publicly disclosed.
- C2 infrastructure may rotate via the `FIRESCALE` GitHub dead-drop — re-validate IOCs after ~2 weeks.

## License

MIT
