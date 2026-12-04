# qsaudit

**Find the cryptography in your code before you have to migrate it.**

`qsaudit` scans a set of repositories for cryptographic use: token signing, TLS and SSH settings, elliptic curves and RSA key sizes, cloud KMS keys, mobile key stores, key and certificate files, and crypto libraries. It writes a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) cryptographic bill of materials (CBOM), lets a reviewer record a decision on every finding, and drafts a quantum-readiness report with a migration backlog.

It is open source so anyone can check how findings are made, and it comes with an [agent skill](#use-it-with-an-ai-agent) that walks an AI coding agent through a full audit.

## Why now
On 1 December 2026 the US NSA asked owners to inventory algorithms outside CNSA 1.0/2.0, naming elliptic curves other than P-384/P-521, EdDSA, DSA and older Diffie-Hellman groups, and to move to post-quantum cryptography. The NSA also says recent advances do not pose "an immediate and widespread threat". Migration still takes years, and it starts with knowing where your cryptography is. `qsaudit` does that first step.

## Install

Download a binary from [Releases](https://github.com/dele-olaore/qsaudit/releases/latest) and check it against `SHA256SUMS`. Release binaries (from v0.2.0) also carry a signed build-provenance attestation:

```sh
gh attestation verify qsaudit-linux-amd64 --repo dele-olaore/qsaudit
```

Or build it (Go 1.22+):

```sh
go install github.com/dele-olaore/qsaudit/cmd/qsaudit@latest
```

## Use

```sh
qsaudit scan    --client "Acme Pay" --repo api=../acme-api --repo app=../acme-mobile --out audit/acme
qsaudit pending --findings audit/acme/findings.json            # what still needs a decision
qsaudit review  --findings audit/acme/findings.json --id 3fa9c1d2e4b5 \
                --decision confirmed --note "signs customer session tokens" --by "Ada"
qsaudit review  --findings audit/acme/findings.json --rule ec-p256 --path app/docs/ \
                --decision false-positive --note "documentation text" --by "Ada"
qsaudit review  --findings audit/acme/findings.json --text \
                --decision false-positive --note "comments and page copy" --by "Ada"
qsaudit add     --findings audit/acme/findings.json --where "live: Cloudflare zone acme.com" \
                --area hygiene --status weak-classical --title "Minimum TLS version is 1.0" --by "Ada"
qsaudit report  --findings audit/acme/findings.json --out audit/acme/report.md
qsaudit report  --findings audit/acme/findings.json --out audit/acme/final.md --final --signed-off-by "Dr B. Cryptographer" \
                --prepared-by "Example Security Ltd"
```

- `scan` writes `findings.json` (for review) and `cbom.json`. Rescanning into the same folder keeps earlier decisions and every finding added by hand.
- Matches in comments, sentences inside strings and page copy (JSX/HTML text) are marked `text`: they name an algorithm rather than use it. They are listed for review but count (in the summary, backlog and CBOM) only once a reviewer confirms them, so a web page that mentions ML-KEM can't make a client look post-quantum ready.
- `review` decisions are `confirmed`, `false-positive` (needs a note) or `needs-human`. Bulk decisions need a `--rule`, `--path` or `--text` scope. `review` and `add` rewrite `cbom.json`, so the CBOM always matches the decisions.
- `add` records what a reviewer found outside the scanned files (live CDN or identity-provider settings, vendor facts). It appears in the report marked *checked by hand*, and in the CBOM if you give `--asset`.
- `report` keeps the "## Engineer's notes" section of the draft it replaces. The report lists false positives with their reasons under "Ruled out on review".
- `report --final` refuses to run until every finding has a decision and someone has signed off. Write it to its own file: the client version never includes the engineer's notes. `--prepared-by` names the firm or team on its first line (optional).

## What a finding means

| Status | Meaning |
|---|---|
| `at-risk` | 256-bit elliptic curves (P-256, X25519, Ed25519, secp256k1), EdDSA, DSA, old Diffie-Hellman: what the advisory asks owners to move away from |
| `upgrade` | RSA-2048, or RSA of unknown size: legacy only |
| `stop-gap` | P-384, P-521, RSA-3072+: acceptable for now, still classical |
| `pq-ready` | ML-KEM, ML-DSA, SLH-DSA or hybrids already in use |
| `weak-classical` | MD5, SHA-1, DES/3DES, RC4, TLS 1.0/1.1: not quantum, but a reviewer will ask |
| `inventory` | Worth knowing during migration (pinning, HSMs, key stores, libraries) |

Findings are grouped into areas that make up the migration backlog: token signing, TLS, SSH, mobile, KMS/HSM, key and certificate files, application cryptography, libraries.

## How it finds things
- **Pattern rules** over source code (JS/TS, Java/Kotlin, Go, Python, PHP, Swift, Dart, C#, Ruby, Rust, C/C++, shell), configuration (nginx, OpenSSL, Envoy, sshd, YAML/JSON/properties) and infrastructure code (Terraform, CloudFormation, Bicep). Rules are in [`internal/audit/rules.go`](internal/audit/rules.go), most specific first, one finding per line. Some rules look a few lines ahead: a TLS group list that includes `X25519MLKEM768` is `pq-ready`, not `at-risk`.
- **Real parsing** of certificates, public and private keys (PEM, DER, PKCS#1/#8, OpenSSH), so sizes and curves are exact.
- **Dependency manifests** (npm, Composer, Go, Maven, Gradle, pip, Pub, CocoaPods, Bundler) for about 70 known crypto libraries.

It is an evidence finder, not a verdict: patterns produce false positives and cannot see runtime configuration, so every finding is meant to be reviewed in context.

## What it never does
- **No secrets in output.** Long token-like strings in snippets are redacted. Key files are reported by type and size only. Lines inside PEM blocks are never read as text.
- **Only the repository.** In a git work tree, git-ignored files are skipped: local secrets and build output are not the code under audit.
- **No network, no execution.** It reads files and runs `git ls-files` / `git rev-parse`. Nothing else.

## Limits
It does not see live systems (load balancers, CDNs, HSMs) unless they are defined in the repositories or a reviewer records them with `add`, vendor binaries and SDK internals, compiled mobile apps, or stored data. Treat a clean scan as "nothing found in these files", not "quantum-safe".

## Use it with an AI agent
[`skills/crypto-exposure-audit/`](skills/crypto-exposure-audit/) is an [Agent Skill](https://agentskills.io): `SKILL.md` plus install scripts and reference notes. It works in any agent that reads skills (Claude Code, Cursor, GitHub Copilot, Codex, Gemini CLI and others): copy the folder into your agent's skills directory (or install it from [Agensi](https://www.agensi.io/skills/crypto-exposure-audit), free). The agent installs the pinned `qsaudit` release (checked against SHA-256 sums written into the scripts), scans, reviews every finding in context, records what it checked by hand, and drafts the report for a person to sign off. Agents without a shell get a manual-inventory fallback.

Delivering the audit to a client or a board? The paid [Crypto Exposure Audit Kit](https://www.agensi.io/skills/crypto-exposure-audit-kit-security-readiness-audits) builds on this skill with scoping, deeper checks, a vendor questionnaire, an executive summary, timeline mapping and the read-out.

Maintainers, after tagging a release:

```sh
tools/pin-skill.sh vX.Y.Z      # pin the skill's install scripts to the new release's checksums; commit
tools/package-skill.sh         # dist/crypto-exposure-audit-vX.Y.Z.zip, with LICENSE and NOTICE inside
```

## Contributing and security
Issues and pull requests are welcome: new rules come with a test in `internal/audit/audit_test.go`. To report a security problem, see [SECURITY.md](SECURITY.md).

## License
Apache License 2.0. Copyright 2026 Cofield AI Limited.
