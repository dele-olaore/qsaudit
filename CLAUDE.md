# CLAUDE.md

qsaudit: open-source crypto inventory / CBOM tool (Apache-2.0, public), with an agent skill in `skills/` that any agent can use.

## Rules
- **This repo is public.** Never commit client names, findings, audit output, or business or sales details.
- **The skill is agent-neutral:** no paths, tools or wording specific to one agent or platform. Its install scripts pin a release by checksum (`tools/pin-skill.sh`); never point them at `latest`.
- **Output never carries secrets:** keep redaction, PEM-block skipping and key-files-by-type-only; `TestNoSecretsInOutput` must keep passing.
- **No network or execution** beyond `git ls-files` / `git rev-parse`.
- Every new rule gets a case in `audit_test.go`. Rules are ordered most specific first; one finding per line.
- Keep `go 1.22` compatibility (CI tests 1.22 and stable).
- Keep the skill's commands in step with the CLI flags.
- Comment code for human maintainers.

## Commands
- `go vet ./... && go test -race ./...`
- Release: tag `vX.Y.Z` on main → `.github/workflows/release.yml` publishes binaries + SHA256SUMS.
