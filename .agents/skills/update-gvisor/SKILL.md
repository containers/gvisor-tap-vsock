---
name: update-gvisor
description: >-
  Use when the user wants to update, bump, or refresh the gvisor.dev/gvisor
  dependency. Bump using commits from upstream’s go branch only; surface
  several candidate commits with a changelog from the repo’s current version.
  Verify each candidate SHA includes regenerated Go artifacts (e.g. state
  autogen); on go, those files often land in the commit after the hand-written
  change.
---

# Update gvisor.dev/gvisor (go branch only)

## Why the `go` branch

Upstream is [google/gvisor](https://github.com/google/gvisor). **`main` and `release-*` tags are not valid targets for `go get` in this project**: they assume Bazel and omit or mismatch Go-generated artifacts, which breaks builds (see `doc/MAINTAINERS.md` and [Using go get](https://github.com/google/gvisor?tab=readme-ov-file#using-go-get)).

**Always pin to a full commit hash on the [`go`](https://github.com/google/gvisor/tree/go) branch** (e.g. `go get gvisor.dev/gvisor@<40-char-sha>`). Do not use `master`/`main` or release tags for the module version.

## Prerequisites in this repo

- Current requirement lives in `go.mod` under `gvisor.dev/gvisor` (pseudo-version like `v0.0.0-20251220000015-517913d17844`).
- Dependencies are **vendored**: after changing the module version, run `go mod vendor` (and keep `vendor/` + `go.sum` consistent).
- Validate with `go build ./...` and project tests as appropriate.

## Step 1 — Record the current revision

1. Read the `gvisor.dev/gvisor` line in `go.mod`.
2. The **pseudo-version** ends with `-<12+ hex commit prefix>` (e.g. `517913d17844`). That is the **current upstream commit** (abbreviated). Resolve to a full 40-character hash when comparing logs (e.g. `git rev-parse <prefix>` in a gvisor checkout, or use the hash GitHub shows for that commit).

Optional: `go list -m -json gvisor.dev/gvisor` confirms the resolved version in the module cache.

## Step 2 — Fetch history on the `go` branch only

Use a local clone of `https://github.com/google/gvisor` **checked out at `origin/go`** (shallow clone is fine if you deepen enough to include the current commit and newer tips).

Suggested commands:

```bash
git clone --filter=blob:none -b go https://github.com/google/gvisor.git /tmp/gvisor-go
cd /tmp/gvisor-go
git fetch origin go
CURRENT_FULL=$(git rev-parse <current-commit-prefix-from-go.mod>)
```

## Step 3 — Build several candidate commits (user choice)

Do **not** default to a single “latest” without context. Propose **at least 3 options**, for example:

| Option | Role | How to pick |
|--------|------|-------------|
| **A** | Conservative | Tip of `go` at start of task, or a commit a few days old with a clean CI story if known |
| **B** | Middle | A recent merge point or weekly-ish step between current and tip |
| **C** | Aggressive | `origin/go` **HEAD** (newest) |

For each candidate, record:

- Full **40-character** SHA (what `go get` should use).
- **Commit date** (author or committer, be consistent).
- **One-line** subject from `git log -1 --format=%s`.
- **`go` directive** from the candidate’s `go.mod`, and whether it is newer than ours (see below).
- Short **rationale** (e.g. “newest on go”, “includes tcpip fix for …”, “smaller delta from current”).

### Check the `go` directive of each candidate (required)

`go get` raises the `go` directive in our `go.mod` to the highest one required by any dependency. If a candidate’s `go.mod` requires a newer Go than ours (even a patch bump, e.g. `1.25.0` → `1.25.5`), bumping gvisor **silently raises the minimum Go version of this project**, which drops support for the Go versions tested in CI (`go-version` matrix in `.github/workflows/go.yml`).

1. Compare our directive with each candidate’s:

   ```bash
   grep -E '^(go|toolchain) ' go.mod                                   # ours
   git -C /tmp/gvisor-go show <CANDIDATE_FULL>:go.mod | grep -E '^(go|toolchain) '
   ```

2. **If any candidate requires a newer Go**, flag it in the candidate table and **ask the user** whether raising the minimum Go version is acceptable. Do not proceed with such a candidate without explicit approval.

3. Also offer the **newest commit on `go` that does not raise our `go` directive**, as an extra candidate. Walk the first-parent history (the `Merge release-… (automated)` commits that make up the `go` branch mainline) of commits that changed `go.mod`, newest first, until one is compatible; the newest compatible pin is the first parent of the commit after it:

   ```bash
   OURS=$(awk '$1=="go"{print $2}' go.mod)
   cd /tmp/gvisor-go
   NEWER=
   for c in $(git log --first-parent --format=%H origin/go -- go.mod); do
     v=$(git show "$c:go.mod" | awk '$1=="go"{print $2}')
     if [ "$(printf '%s\n%s\n' "$v" "$OURS" | sort -V | tail -n1)" = "$OURS" ]; then
       if [ -z "$NEWER" ]; then git rev-parse origin/go; else git rev-parse "$NEWER^1"; fi
       break
     fi
     NEWER=$c
   done
   ```

   This commit can be much older than the tip; show its date and the changelog it **misses** compared with the tip (`git log --oneline <COMPAT>..origin/go`), so the user can weigh staying on the current Go version against the fixes they would forgo.

### Verify each candidate is a complete module snapshot (required)

On the **`go` branch**, upstream sometimes **splits** work across commits: hand-written changes land in one commit, and **regenerated Go files** (notably `*_state_autogen.go`, `*_unsafe_state_autogen.go`, and other `*_autogen.go` outputs under `pkg/`) land in a **follow-up** commit. **Not every commit on `go` is safe to pin** with `go get @<sha>`—a SHA that updates types or serialized state without the matching autogen refresh in the **same** tree state can break consumers.

For **each** candidate SHA before presenting it:

1. **Inspect what the commit touches**:

   ```bash
   git show --pretty=format: --name-only <CANDIDATE_FULL>
   ```

2. **If the commit changes hand-written gVisor sources** (e.g. under `pkg/tcpip/`, `pkg/buffer/`, `pkg/state/`, `pkg/refs/`) **in ways that typically require codegen**, check whether **that same commit** also updates the corresponding generated files (`*state_autogen.go`, etc.). If it does not:

   - **Advance the candidate** to the **next commit on `go`** (often the immediate child) that adds the missing generated files, **or**
   - Drop that SHA and pick another anchor (e.g. a later merge point) that **does** include a consistent autogen set.

3. **If the only purpose** of a candidate was “this one-line log entry,” still **pin the full revision** that leaves the tree consistent—usually the **last** commit in a short chain that includes autogen.

When in doubt, compare with **`git log --oneline -5 <CANDIDATE_FULL>`** and walk forward until `git show --name-only` shows the expected `*_autogen.go` / `*_state_autogen.go` updates alongside (or immediately after) the functional change. **Call this out explicitly** in the candidate table when the “interesting” commit and the **pin SHA** differ (e.g. “Feature described in `abc1234`; use `def5678` for `go get`—adds state autogen.”).

## Step 4 — Changelog from the current version (required)

Between **`CURRENT_FULL`** and each candidate **`CANDIDATE_FULL`**, generate a reviewable delta:

```bash
git log --oneline --no-decorate CURRENT_FULL..CANDIDATE_FULL
```

Enhance the summary for maintainers:

1. **High-level overview** (a short paragraph): themes of changes (e.g. TCP/IP stack, buffer pooling, locking, IPv4/IPv6, gonet adapters).
2. **Notable commits**: cherry-pick 5–15 bullets from the log—prefer subjects touching `pkg/tcpip/`, `pkg/buffer/`, `pkg/sync/`, `pkg/waiter/`, `pkg/atomicbitops/`, or other paths this repo vendors (see `vendor/modules.txt` / `vendor/gvisor.dev/gvisor/`).
3. **Risk callouts**: large refactors, API renames, behavior changes in stack/endpoints, anything that might force code changes outside `vendor/`.

If the range is huge, **narrow** with path filters, e.g.:

```bash
git log --oneline CURRENT_FULL..CANDIDATE_FULL -- pkg/tcpip pkg/buffer pkg/waiter pkg/sync pkg/atomicbitops
```

Present the changelog **per candidate** (or one shared log if options are nested) so the user can choose knowingly.

## Step 5 — After the user selects a commit

1. Run:

   ```bash
   go get gvisor.dev/gvisor@<FULL_40_CHAR_SHA>
   go mod tidy
   go mod vendor
   ```

   Then check `git diff go.mod` for changes to the `go` or `toolchain` lines. If either changed and the user has not already approved it, **stop and ask** before continuing. If a newer minimum Go version is approved, update the `go-version` matrix in `.github/workflows/go.yml` so CI no longer tests Go versions below the new minimum.

2. Build and test:

   ```bash
   make cross
   ```

   Run targeted tests if the bump touches networking behavior (project’s `test/`, CI scripts, etc.).

3. Summarize the PR/commit for humans: old pseudo-version → new, full SHA, any `go` directive change, and 2–3 bullets from the changelog.

## Anti-patterns

- Using **`main`**, **`master`**, or **`release-*` tags** as the module version for this project.
- Running **`go get gvisor.dev/gvisor@latest`** without verifying the resolved revision is on the **`go`** branch and without showing commit options plus changelog.
- Proposing **`go get` SHAs** from `go` **without checking** that the revision includes **regenerated Go files** where the branch split hand-written edits and autogen across consecutive commits.
- Vendoring updates without **`go mod tidy`** when imports or indirect deps shift.
- Letting a gvisor bump **silently raise the `go` directive** in `go.mod` without asking the user and without offering a candidate that keeps the current Go version.

## Reference

- Maintainer notes: `doc/MAINTAINERS.md` (“Updating the gvisor.dev/gvisor go module”).
- Upstream README: [Using go get](https://github.com/google/gvisor?tab=readme-ov-file#using-go-get).
