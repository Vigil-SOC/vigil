# Releasing

Releases are cut by [release-please](https://github.com/googleapis/release-please) from two kinds of branch. [`release.yml`](../.github/workflows/release.yml) builds, signs and publishes the images for any `vX.Y.Z` tag, whichever branch it was cut from. Image tags are described in the [README](../README.md#quick-start).

| Branch | Releases | How |
|---|---|---|
| `main` | Minors (`1.2.0`, `1.3.0`, …) and majors | A maintainer merges `main`'s release PR |
| `release/X.Y.x` | Fix releases (`X.Y.1`, `X.Y.2`, …) | A maintainer merges that branch's release PR |

A merge to `main` makes no release. Daily betas of `main` are a separate path ([`beta.yml`](../.github/workflows/beta.yml)).

## A minor release, by hand

`main` always has one open release PR, titled for the next minor (`chore(main): release 1.3.0`). It collects the changelog as PRs merge and stays open until a maintainer decides it is time. To release, merge it. That tags `v1.3.0`, which:

1. runs `release.yml` to build and publish the images, and
2. runs [`release-branch.yml`](../.github/workflows/release-branch.yml), which creates `release/1.3.x` at the tag's commit.

Each minor adds a release branch; older ones stay, and keep taking fix releases, until a maintainer retires them. The open lines are the [`release/*` branches](https://github.com/Vigil-SOC/vigil/branches/all?query=release%2F).

### Retiring a line

Run **Actions → Release branch → Run workflow** with `retire` set to the branch, e.g. `release/1.2.x`. It deletes that branch and its release-please branch (`release-please--branches--release/1.2.x--components--vigil`) if present, and lists both in the run's summary. Tags, images and GitHub releases stay. It refuses, and deletes nothing, when:

- the name is not `release/<major>.<minor>.x`, or no such branch exists;
- it is the highest `release/*` branch (the current line is not retired this way);
- a pull request into it is open (the run lists them; merge or close them first).

Nothing retires a line automatically, so someone has to remember to. The day the branch is retired is the line's end of support ([SECURITY.md](../SECURITY.md#supported-versions)).

For a major, run the **release-please** workflow from `main` with `major` (**Actions → release-please → Run workflow**), then merge the PR it opens or updates.

## Fix releases

A fix release carries no database migration and no schema change. Every fix merges to `main` first. Nothing merges from `main` into the release branch, or back.

A commit landing on `release/X.Y.x` makes release-please open a release PR on that branch for `X.Y.(Z+1)`. Merging it tags `vX.Y.(Z+1)` and `release.yml` builds it. The release PR bumps only the patch: the workflow adds a `Release-As: X.Y.(Z+1)` commit to the branch, which pins the version whatever `main`'s versioning setting says.

Each open line has its own release PR and its own `.github/.release-please-manifest.json`, which starts at `X.Y.0`. After a fix release, `main`'s manifest and `VERSION` still read `X.Y.0`; that is expected. Betas are numbered from `main`'s `VERSION`.

A stable build of a version below the highest `vX.Y.Z` tag (a fix release for an older minor, or a re-run of an older tag's release workflow) pushes `<version>`, `<major>.<minor>` and `sha-<short>` only, and leaves `latest`, `stable` and the GitHub Release "Latest" badge on the highest tag.

CI (the CI/CD Pipeline, and the Helm chart check for chart changes) runs on pushes to and pull requests into `release/**`, as it does for `main`.

A release branch runs the workflows it was cut with, not `main`'s. A fix to release tooling, or a newly required check, has to be copied to each open line like any other fix.

[`release-cve-scan.yml`](../.github/workflows/release-cve-scan.yml) runs Trivy weekly against the published images of the newest tag on each open `release/X.Y.x` branch, with that branch's `.trivyignore`, and its summary lists every fixable CRITICAL by line, image and fixed version. A red run means that line needs a fix release with the bumped dependency or base image, made like any other fix: on `main` first, then copied to the release branch. The job only reports; a person decides. To scan one version or line by hand, run it with a `target` (`1.2.1` or `1.4.x`).

### Backporting a fix

Add the `backport` label to a PR that merged into `main`, or label it before it merges: the copy starts when the PR is merged and labeled, whichever happens last. [`backport.yml`](../.github/workflows/backport.yml) then:

- cherry-picks the PR's squash commit onto every open `release/X.Y.x` branch, newest first, with `git cherry-pick -x` (the copy names the original commit, and keeps its title for the release changelog), and opens one `Backport #N: <title>` PR into each branch with the release-please App token, so CI runs on it. Each line's PR is merged or closed on its own;
- opens a line's PR as a **draft with the conflict markers committed** if the commit does not apply cleanly there, and does nothing more. `release-guard.yml` fails it until someone resolves the conflicts and marks it ready;
- skips each line that already has this PR's copy (a `backport/N-to-release/X.Y.x` branch), so removing and re-adding the label opens only the missing copies: on a line cut since, or where an earlier copy was closed and its branch deleted. If every line already has one, it stops;
- comments on the PR and stops if no release branch exists yet.

A draft on an older line whose code never had the bug is closed, not resolved.

Only that one commit is copied. A fix that depends on earlier commits that are not on the release branch conflicts; resolve it by hand or leave it on `main`.

The usual conflict is in `CHANGELOG.md`: `main`'s `## Upgrade notes (unreleased)` holds notes from fixes the release branch never got. Resolve it by keeping only this fix's own note under that heading, and drop the others.

[`release-guard.yml`](../.github/workflows/release-guard.yml) runs on every PR into `release/**`, backports or not, and fails when the PR:

- changes anything under `core/upgrade/versions/` or `core/upgrade/head_schema.json` (no migration or schema change in a fix release),
- changes more than 300 lines, added plus deleted (too big to be a fix), or
- adds a line starting with a `<<<<<<<` or `>>>>>>>` conflict marker (a conflicted copy not yet resolved). A `=======` line alone passes, since a Markdown heading underline looks the same.

A revision on `main` also writes its id, alone, into `core/upgrade/versions/HEAD`. Two revisions from the same head change that same line, so the second conflicts until it is rebased onto the new head or carries a merge revision.

Release PRs go through the same check; they only touch the manifest and changelog.

## Repository settings

Not code, so an admin sets them:

- The release-please GitHub App (`RELEASE_PLEASE_APP_ID`, `RELEASE_PLEASE_PRIVATE_KEY`) writes the `Release-As` commit straight to the branch and creates and deletes `release/*` branches. It must be a bypass actor on the rulesets below.
- Add a `release/**` ruleset mirroring the "main branch protection" ruleset: pull requests and CI required for everyone else, the App (installation id as in main's `bypass_actors`) as bypass. Without it the flow still works, but the release branch is unprotected.
- A `backport` label: `gh label create backport -d "Copy this merged fix onto every open release branch"`.
- Label nothing `backport` until the factory's default-branch-only review setting ([vigil-factory#24](https://github.com/Vigil-SOC/vigil-factory/issues/24)) is on. Without it the factory treats the copy PRs as outside PRs, and can close them as already on `main` or merge `main` into them.
- Require the `Release guard` check on the `release/**` ruleset, next to CI.
- The `release-approvals` check (`release-approvals.yml`) is required by a ruleset of its own, "release approvals", on `main` and `release/**`, whose only bypass actor is the release-please App. It fails on a release PR (head branch `release-please--*` or `medic-pack/*`) until two people with write access have approved, and passes at once on every other PR. A release PR lists two `release-approvals` entries, one per trigger; each review re-runs the `pull_request` one so both agree. If that re-run fails, the review run logs an error saying so, and the `pull_request` check has to be re-run by hand.
