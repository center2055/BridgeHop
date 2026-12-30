# Owner-apply: GitHub workflows (ci / nightly / release)

## Why this exists

The rewritten `.github/workflows/{ci,nightly,release}.yml` (spec
D12, K1–K6) are committed on branch `feat/bridgehop-spec-p0-p1`, but
the GitHub App integration used to push that branch has no
`workflows` permission (GitHub returns 403), so the workflow files
themselves were not pushed. Only the repository owner (or someone
with a token that has the `workflows` scope) can land them.

`docs/owner-apply-workflows.patch` is the exact unified diff of the
three workflow files against `main`, generated with:

```sh
git diff main -- .github/workflows/ci.yml \
                 .github/workflows/release.yml \
                 .github/workflows/nightly.yml \
  > docs/owner-apply-workflows.patch
```

Generated 2026-12-30 against:

- `main` = `c929ff42c78b929b89828691a6c4068bd2580685`
  (has `ci.yml` + `release.yml`, no `nightly.yml`)
- branch `feat/bridgehop-spec-p0-p1` = `9e691783509f3aa82a8fde0558122b1d7f7375d9`

Diff stat: `ci.yml` +77/−5, `nightly.yml` new file (+157/−0),
`release.yml` rewritten (+457/−56); 3 files, 691 insertions, 61
deletions. If `main` has moved since, regenerate the
patch with the command above instead of forcing this one.

## Apply (one command, from a clone that has both branches)

```sh
git fetch origin && git checkout -b owner-apply-workflows origin/main && git show feat/bridgehop-spec-p0-p1:docs/owner-apply-workflows.patch | git apply --check && git show feat/bridgehop-spec-p0-p1:docs/owner-apply-workflows.patch | git apply && git status --short
```

If you only have the patch file (e.g. downloaded from the PR), the
equivalent is, on a clean checkout of `main`:

```sh
git apply --check owner-apply-workflows.patch && git apply owner-apply-workflows.patch
```

Expected `git status --short` after applying:

```text
 M .github/workflows/ci.yml
 M .github/workflows/release.yml
?? .github/workflows/nightly.yml
```

Then review, commit and push with your own credentials, e.g.:

```sh
git add .github/workflows/ci.yml .github/workflows/nightly.yml .github/workflows/release.yml
git commit -m "ci: owner-apply rewritten workflows (D12, K1-K6)"
git push -u origin owner-apply-workflows
```

and merge that branch into `main` (PR or direct push, your choice).
Do not add any secrets to these files; signing secrets/variables
(`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEY_ALIAS`,
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_CERT_SHA256`,
`WEBVIEW2_CAB_SHA256`) are read from repository settings by the
release workflow and are set up separately (see `docs/TERMUX.md`).

## Verify after applying

1. **Files match the branch versions** (before committing, in the
   clone that has the feature branch):

   ```sh
   for f in ci nightly release; do
     git show "feat/bridgehop-spec-p0-p1:.github/workflows/$f.yml" \
       | cmp - ".github/workflows/$f.yml" && echo "$f.yml OK"
   done
   ```

2. **Patch applies cleanly to fresh `main`** — already verified
   2026-12-30 locally: fresh detached worktree of `main`
   (`c929ff4`), `git apply --check` passed, `git apply` succeeded,
   and all three resulting files were byte-identical (`cmp`) to the
   branch versions. Re-run the one-command apply above to repeat.

3. **CI runs**: push the branch / open the PR and confirm the `CI`
   workflow (push to `main` + `pull_request`) goes green. This is
   the first real execution of the new CI — until then it is
   **UNVERIFIED**.

4. **Nightly**: after merge, run it once manually
   (Actions → Nightly → Run workflow; it also runs daily 03:17 UTC)
   and confirm it passes or files its redacted failure issue.

5. **Release**: do **not** dispatch casually — a manual run creates
   a draft release for the given version (publishing only if
   `publish=true` is explicitly set; a `v*` tag push never publishes
   by itself). First release run is **UNVERIFIED** until the draft
   assets (desktop bundles, signed universal APK, `SHA256SUMS`,
   SBOM, attestations) are inspected; the Android job fails naming
   the missing secret if signing secrets are absent, and never
   publishes a debug APK.

Once CI + nightly have run green on `main`, update
`docs/TRACEABILITY.md` / `docs/TEST-RESULTS.md` rows D12, E3,
K1–K6, G5, G6 from PARTIAL (owner-apply) / UNVERIFIED to their
evidence-backed status.
