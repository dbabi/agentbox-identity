# Agent instructions

These rules apply to Codex, Claude and every other agent working in this repository.

## Docs

- Every change to `README.md`, `art/README.md` or `docs/wiki/*.md` follows [docs/STYLE.md](docs/STYLE.md).
- Run `hack/docs-lint.sh` before you push a docs change. It must pass. CI runs it in the `lint` job.
- Evidence (results, timings, pass counts) goes in `docs/wiki/Testing-and-Gates.md`, with the raw output in `results/`.

## Changes

1. Every change starts with a GitHub issue.
2. Branch from `main` as `issue-<n>-<slug>`. Never push to `main`.
3. Run `go vet ./... && go test -race ./...`, `scripts/demo.sh`, and `sandbox/gate.sh` for any change to the broker,
   the sockets or the sandbox scripts.
4. Open a pull request with `Closes #<n>` in the body.
5. Merge only when the `test` and `lint` jobs are green. Squash merge on GitHub:
   `gh pr merge <n> --squash --delete-branch`.

## Commit identity

Commits on branches use the repo's git config, `Ammar Al-Dbabi <aldbabi.ammar@gmail.com>`; do not change it. The
squash commits on `main` are authored by the owner's GitHub account, with GitHub as the committer, as in agentbox.

## Safety

- Every listener binds 127.0.0.1 or a Unix socket. Tests and probes touch only this machine and its own sandboxes.
- No real credentials anywhere: fake keys and stand-in services only.
