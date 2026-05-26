#!/usr/bin/env bash
# hunt_trojanized_pypi_github.sh
#
# Org-wide hunt for the trojanized-PyPI-with-cloud-cred-exfil class of supply chain
# compromise. Lead example: durabletask 1.4.1 / 1.4.2 / 1.4.3 (TeamPCP, May 2026,
# Wiz primary). Reusable for any campaign of the same class — edit the IOC arrays
# below.
#
# Companion to:
#   13 - Detection/_IR Playbook - Trojanized PyPI Package with On-Import Cloud Credential Exfil.md
#   06 - IOCs/durabletask@1.4.1-1.4.3 (Package).md
#   06 - IOCs/t.m-kosche.com (domain).md
#   06 - IOCs/83.142.209.194 (IP).md
#
# Requirements: gh (authenticated), git, grep, jq.
# Read-only: clones each repo shallow, scans, deletes the clone.
#
# Usage:
#   ./hunt_trojanized_pypi_github.sh                              # fully interactive, asks for everything
#   ./hunt_trojanized_pypi_github.sh <owner>                      # org or user; prompts for repo filter
#   ./hunt_trojanized_pypi_github.sh <owner> <repo>               # single repo, no prompts
#   ./hunt_trojanized_pypi_github.sh <owner> --all                # scan every repo, no prompts
#   ./hunt_trojanized_pypi_github.sh <owner> --filter "api,web"   # comma-separated substring filter
#   add --keep-clones at the end of any form to keep repo clones for debugging
#
# Owner can be either a GitHub org OR a GitHub user (the script auto-detects).
#
# Exit codes:
#   0  no hits
#   1  one or more hits found (review HITS.tsv)
#   2  prerequisite or argument error
#   3  user aborted at confirmation prompt

set -u
set -o pipefail

# ----- Argument + interactive prompt handling --------------------------------

OWNER=""
MODE=""           # "all" | "single" | "filter" | "" (ask)
REPO_ARG=""
FILTER_ARG=""
KEEP_CLONES=0

for a in "$@"; do
  case "$a" in
    --keep-clones) KEEP_CLONES=1 ;;
    --all)         MODE="all" ;;
    --filter)      MODE="filter" ;;  # filter value comes next
    --*)           ;;
    *)
      if [[ -z "$OWNER" ]]; then
        OWNER="$a"
      elif [[ "$MODE" == "filter" && -z "$FILTER_ARG" ]]; then
        FILTER_ARG="$a"
      elif [[ -z "$REPO_ARG" && "$MODE" != "all" && "$MODE" != "filter" ]]; then
        REPO_ARG="$a"
        MODE="single"
      fi
      ;;
  esac
done

ask() {
  # ask <prompt> <default> -> echoes the answer (uses default if user hits enter)
  local prompt="$1"
  local default="${2:-}"
  local answer
  if [[ -n "$default" ]]; then
    read -r -p "$prompt [$default]: " answer
    echo "${answer:-$default}"
  else
    read -r -p "$prompt: " answer
    echo "$answer"
  fi
}

for bin in gh git grep jq; do
  command -v "$bin" >/dev/null 2>&1 || { echo "missing prerequisite: $bin" >&2; exit 2; }
done

# Portable SHA-256: prefer sha256sum (Linux), fall back to shasum -a 256 (macOS).
if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; }
else
  sha256_of() { echo ""; }
  echo "warning: neither sha256sum nor shasum found — payload hash scan disabled" >&2
fi

# Directories we never want to scan recursively (noise + perf).
EXCLUDE_DIRS=( .git node_modules .venv venv __pycache__ .tox .mypy_cache .pytest_cache dist build .next .nuxt vendor )
GREP_EXCLUDES=()
for d in "${EXCLUDE_DIRS[@]}"; do GREP_EXCLUDES+=( "--exclude-dir=$d" ); done
gh auth status >/dev/null 2>&1 || { echo "gh is not authenticated. run: gh auth login" >&2; exit 2; }

if [[ -z "$OWNER" ]]; then
  GH_LOGIN="$(gh api user -q '.login' 2>/dev/null || true)"
  OWNER="$(ask "GitHub owner (org or user)" "$GH_LOGIN")"
fi
[[ -z "$OWNER" ]] && { echo "no owner supplied" >&2; exit 2; }

# Detect owner type (org vs user) so we use the right gh subcommand.
OWNER_TYPE="$(gh api "users/$OWNER" -q '.type' 2>/dev/null || echo "Unknown")"
if [[ "$OWNER_TYPE" != "Organization" && "$OWNER_TYPE" != "User" ]]; then
  echo "owner '$OWNER' not found on GitHub (or not visible to your token)" >&2
  exit 2
fi

if [[ -z "$MODE" ]]; then
  echo
  echo "scan mode:"
  echo "  1) single repo"
  echo "  2) all repos for $OWNER"
  echo "  3) filter by substring"
  CHOICE="$(ask "choose 1/2/3" "2")"
  case "$CHOICE" in
    1) MODE="single"
       REPO_ARG="$(ask "repo name (without owner)")"
       [[ -z "$REPO_ARG" ]] && { echo "no repo supplied" >&2; exit 2; } ;;
    2) MODE="all" ;;
    3) MODE="filter"
       FILTER_ARG="$(ask "comma-separated substrings to match in repo names")"
       [[ -z "$FILTER_ARG" ]] && { echo "no filter supplied" >&2; exit 2; } ;;
    *) echo "invalid choice" >&2; exit 2 ;;
  esac
fi

# ----- IOC configuration (edit for new campaigns) -----------------------------

# Package + version IOCs as regex alternatives (PyPI pin syntax variants covered).
PKG_REGEX='durabletask[[:space:]]*([=<>~!]=?|@)[[:space:]]*"?1\.4\.[123]"?'

# Network IOCs (domains, IPs). One regex; word-boundary anchored where possible.
# Sources: Wiz (t.m-kosche.com / 83.142.209.194), SafeDep (check.git-service.com / 160.119.64.3 / 185.95.159.32)
# Endor Labs / Phoenix Security (2026-05-20+) recommend wildcard egress block on the
# parent domains (*.git-service.com / *.m-kosche.com) — captured via the parent-domain
# alternation below. The FIRESCALE token is the GitHub commit-search dead-drop keyword
# used by the stage-2 worm for C2 rotation; it is high-fidelity in CI/workflow files.
NET_REGEX='t\.m-kosche\.com|m-kosche\.com|check\.git-service\.com|git-service\.com|83\.142\.209\.194|83\.142\.209\.11|83\.142\.209\.203|160\.119\.64\.3|185\.95\.159\.32|FIRESCALE'

# Payload SHA-256 IOCs (known-bad wheel / source files). Add one hash per line.
# Sources: SafeDep, StepSecurity, Upwind, Endor Labs, Phoenix Security, Wiz (2026-05-20+)
# 069ac1dc = rope.pyz stage-2 payload
# 3de04fe2 = durabletask 1.4.1 sdist (.tar.gz)
# 85f54c08 = durabletask 1.4.2 sdist (.tar.gz)
# c0b094e4 = durabletask 1.4.3 sdist (.tar.gz)
# 7d80b3ef = durabletask 1.4.1 wheel (.whl)  -- added 2026-05-26 from StepSecurity/Upwind
# aeaf583e = durabletask 1.4.2 wheel (.whl)  -- added 2026-05-26 from StepSecurity/Upwind
# 877ff253 = durabletask 1.4.3 wheel (.whl)  -- added 2026-05-26 from StepSecurity/Upwind
HASH_IOCS=(
  '069ac1dc7f7649b76bc72a11ac700f373804bfd81dab7e561157b703999f44ce'
  '3de04fe2a76262743ed089efa7115f4508619838e77d60b9a1aab8b20d2cc8bf'
  '85f54c089d78ebfb101454ec934c767065a342a43c9ee1beac8430cdd3b2086f'
  'c0b094e46842260936d4b97ce63e4539b99a3eae48b736798c700217c52569dc'
  '7d80b3ef74ad7992b93c31966962612e4e2ceb93e7727cdbd1d2a9af47d44ba8'
  'aeaf583e20347bf850e2fabdcd6f4982996ba023f8c2cd56bbd299cfd56516f5'
  '877ff2531a63393c4cb9c3c86908b62d9c4fc3db971bc231c48537faae6cb3ec'
)

# Files where manifest + lockfile evidence lives.
MANIFEST_GLOBS=(
  'requirements*.txt' 'requirements/*.txt'
  'pyproject.toml' 'Pipfile' 'Pipfile.lock' 'poetry.lock' 'uv.lock'
  'setup.py' 'setup.cfg' 'constraints*.txt' 'requirements.lock'
)

# Time window for "did CI resolve the bad version" git-log scan.
# Edit if hunting a different campaign.
WINDOW_SINCE='2026-05-12'
WINDOW_UNTIL='2026-05-26'

# ----- Output setup -----------------------------------------------------------

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUTDIR="./_hunt_${OWNER}_${TS}"
mkdir -p "$OUTDIR"
HITS="$OUTDIR/HITS.tsv"
SUMMARY="$OUTDIR/SUMMARY.md"
LOG="$OUTDIR/run.log"

# tsv schema
printf "repo\tcategory\tfile\tline\tevidence\n" > "$HITS"

log() { printf "[%s] %s\n" "$(date -u +%H:%M:%S)" "$*" | tee -a "$LOG"; }

# ----- Repo enumeration -------------------------------------------------------

log "enumerating repos: owner=$OWNER type=$OWNER_TYPE mode=$MODE"
case "$MODE" in
  single)
    REPOS=( "${OWNER}/${REPO_ARG}" )
    ;;
  all)
    REPOS=()
    while IFS= read -r line; do REPOS+=("$line"); done \
      < <(gh repo list "$OWNER" --limit 1000 --json nameWithOwner -q '.[].nameWithOwner')
    ;;
  filter)
    ALL_REPOS=()
    while IFS= read -r line; do ALL_REPOS+=("$line"); done \
      < <(gh repo list "$OWNER" --limit 1000 --json nameWithOwner -q '.[].nameWithOwner')
    IFS=',' read -ra PATTERNS <<<"$FILTER_ARG"
    REPOS=()
    for r in "${ALL_REPOS[@]}"; do
      for p in "${PATTERNS[@]}"; do
        p_trimmed="$(echo "$p" | xargs)"
        [[ -z "$p_trimmed" ]] && continue
        if [[ "$r" == *"$p_trimmed"* ]]; then REPOS+=("$r"); break; fi
      done
    done
    ;;
esac

log "found ${#REPOS[@]} repos"
[[ ${#REPOS[@]} -eq 0 ]] && { log "no repos to scan — check owner/filter and gh auth scope"; exit 2; }

# Confirmation prompt before cloning, unless --all was explicit and there are <=20 repos
if [[ ${#REPOS[@]} -gt 20 ]]; then
  echo
  echo "about to scan ${#REPOS[@]} repos. preview:"
  printf '  %s\n' "${REPOS[@]:0:10}"
  [[ ${#REPOS[@]} -gt 10 ]] && echo "  ... and $(( ${#REPOS[@]} - 10 )) more"
  CONFIRM="$(ask "proceed? (y/n)" "y")"
  [[ "$CONFIRM" =~ ^[Yy] ]] || { echo "aborted by user"; exit 3; }
fi

CLONEROOT="$OUTDIR/clones"
mkdir -p "$CLONEROOT"

# ----- Per-repo scan ----------------------------------------------------------

HITCOUNT=0

scan_one() {
  local nwo="$1"
  local safe="${nwo//\//__}"
  local dir="$CLONEROOT/$safe"

  log "  → $nwo"

  # Shallow clone with full default-branch history depth=200 for log scan.
  # Capture stderr to filter the noisy empty-repo advisory before logging.
  local _tmpstderr
  _tmpstderr=$(mktemp)
  if ! git clone --quiet --depth 200 --no-tags "https://github.com/${nwo}.git" "$dir" 2>"$_tmpstderr"; then
    cat "$_tmpstderr" >> "$LOG"
    rm -f "$_tmpstderr"
    log "    clone failed (private/archived/empty?), skipping"
    return
  fi
  grep -v "warning: You appear to have cloned an empty repository" "$_tmpstderr" >> "$LOG" 2>/dev/null || true
  rm -f "$_tmpstderr"

  # Empty repo — cloned successfully but has no commits; nothing to scan.
  if ! git -C "$dir" rev-parse HEAD >/dev/null 2>&1; then
    log "    empty repo — nothing to scan"
    [[ "$KEEP_CLONES" -eq 0 ]] && rm -rf "$dir"
    return
  fi

  # (a) Current-tree manifest scan -------------------------------------------
  local include_args=()
  for g in "${MANIFEST_GLOBS[@]}"; do
    # grep --include matches basename patterns; strip leading path component if any.
    include_args+=( "--include=$(basename "$g")" )
  done

  while IFS=: read -r f n line; do
    [[ -z "$f" ]] && continue
    printf "%s\tmanifest-pin\t%s\t%s\t%s\n" "$nwo" "$f" "$n" "$(echo "$line" | tr '\t' ' ' | cut -c1-200)" >> "$HITS"
    HITCOUNT=$((HITCOUNT+1))
  done < <(grep -RInE "${GREP_EXCLUDES[@]}" "${include_args[@]}" "$PKG_REGEX" "$dir" 2>/dev/null \
            | sed "s|$dir/||")

  # (b) Any-file network IOC scan (catches code, configs, docs, sample env) --
  while IFS=: read -r f n line; do
    [[ -z "$f" ]] && continue
    printf "%s\tnetwork-ioc\t%s\t%s\t%s\n" "$nwo" "$f" "$n" "$(echo "$line" | tr '\t' ' ' | cut -c1-200)" >> "$HITS"
    HITCOUNT=$((HITCOUNT+1))
  done < <(grep -RInE "${GREP_EXCLUDES[@]}" "$NET_REGEX" "$dir" 2>/dev/null \
            | sed "s|$dir/||")

  # (c) Git-log scan: did any commit in the window touch a manifest with the bad pin?
  local logout
  logout=$(git -C "$dir" log --since="$WINDOW_SINCE" --until="$WINDOW_UNTIL" -p -- \
            requirements*.txt poetry.lock Pipfile.lock uv.lock pyproject.toml 2>/dev/null \
            | grep -nE "$PKG_REGEX" 2>/dev/null || true)
  if [[ -n "$logout" ]]; then
    printf "%s\tgit-history\tWINDOW_%s_to_%s\t-\t%s\n" "$nwo" "$WINDOW_SINCE" "$WINDOW_UNTIL" \
      "$(echo "$logout" | head -1 | tr '\t' ' ' | cut -c1-200)" >> "$HITS"
    HITCOUNT=$((HITCOUNT+1))
  fi

  # (d) GitHub Actions workflow scan for outbound to network IOC (heuristic)
  if [[ -d "$dir/.github/workflows" ]]; then
    while IFS=: read -r f n line; do
      [[ -z "$f" ]] && continue
      printf "%s\tworkflow-egress\t%s\t%s\t%s\n" "$nwo" "$f" "$n" "$(echo "$line" | tr '\t' ' ' | cut -c1-200)" >> "$HITS"
      HITCOUNT=$((HITCOUNT+1))
    done < <(grep -RInE "$NET_REGEX" "$dir/.github/workflows" 2>/dev/null \
              | sed "s|$dir/||")
  fi

  # (e) Payload hash scan — SHA-256 every non-.git file against HASH_IOCS
  if [[ ${#HASH_IOCS[@]} -gt 0 ]]; then
    while IFS= read -r -d '' fpath; do
      local fhash
      fhash=$(sha256_of "$fpath")
      [[ -z "$fhash" ]] && continue
      for h in "${HASH_IOCS[@]}"; do
        if [[ "$fhash" == "$h" ]]; then
          local rel="${fpath#$dir/}"
          printf "%s\thash-match\t%s\t-\tSHA256=%s\n" "$nwo" "$rel" "$fhash" >> "$HITS"
          HITCOUNT=$((HITCOUNT+1))
          break
        fi
      done
    done < <(find "$dir" -not -path '*/.git/*' -type f -print0 2>/dev/null)
  fi

  [[ "$KEEP_CLONES" -eq 0 ]] && rm -rf "$dir"
}

for nwo in "${REPOS[@]}"; do
  scan_one "$nwo"
done

# ----- Summary ----------------------------------------------------------------

TOTAL=$(($(wc -l < "$HITS") - 1))
REPO_COUNT="${#REPOS[@]}"
{
  cat <<EOF
# Hunt summary — $OWNER

 - Run timestamp (UTC): $TS
 - Repos scanned: $REPO_COUNT
 - IOC families: PyPI pin (durabletask 1.4.1-1.4.3) + network (t.m-kosche.com / 83.142.209.194)
 - Time window for git-history scan: $WINDOW_SINCE → $WINDOW_UNTIL
 - Total hit rows: $TOTAL

EOF
  if [[ "$TOTAL" -gt 0 ]]; then
    echo "## Hits by category"
    echo
    tail -n +2 "$HITS" | cut -f2 | sort | uniq -c | sort -rn | awk '{printf " - %s: %s\n", $2, $1}'
    echo
    echo "## Repos with hits"
    echo
    tail -n +2 "$HITS" | cut -f1 | sort -u | awk '{printf " - %s\n", $0}'
    echo
    echo "Full table: HITS.tsv. Treat every hit as an incident-class event until proven otherwise. Open the playbook at §4 Triage."
  else
    echo "No hits. Hunt was negative for this IOC set. Re-run with a refreshed IOC list when new campaigns of the class land."
  fi
} > "$SUMMARY"

log "done. summary=$SUMMARY hits=$TOTAL"

if [[ "$TOTAL" -gt 0 ]]; then
  exit 1
else
  exit 0
fi
