---
name: crypto-exposure-audit
description: "Find every use of cryptography in a set of repositories (token signing, TLS and SSH settings, elliptic curves and RSA sizes, KMS keys, mobile key stores, key and certificate files, crypto libraries), review each finding in context, and produce a CycloneDX cryptographic bill of materials (CBOM) and a draft quantum-readiness report with a migration backlog. Use when asked for a crypto exposure audit, crypto inventory, quantum or post-quantum readiness check, PQC migration plan, or CBOM."
license: Apache-2.0
compatibility: "Needs a shell (bash/sh on Linux or macOS, PowerShell on Windows) and either network access to github.com or qsaudit already installed. Read-only: it never changes the code it audits. Without a shell, follow references/no-shell.md."
metadata:
  author: "Cofield AI"
  qsaudit-version: "v0.1.1"
  homepage: "https://github.com/dele-olaore/qsaudit"
---

# Crypto exposure audit

You do the evidence work of a cryptographic exposure audit with the open-source `qsaudit` scanner: find the
cryptography, review every finding in context, and draft the report. A person (ideally a cryptographer) signs the
report off, not you, so be thorough and honest about uncertainty: when you're not sure, mark it `needs-human` and
say why.

## Rules for this work

- **Read only.** Don't change the code you audit, open pull requests or push branches. Fixes come later, as
  separate work.
- **Never copy secrets.** Don't paste key material, tokens or passwords into notes, messages or files. `qsaudit`
  redacts snippets and reports key files by type and size only; keep it that way in what you write.
- **Stay in scope.** Audit only the repositories you were asked to. Look at live systems (CDN, identity provider,
  cloud console) only if you were asked to, and only read them.
- If your environment refuses a command, don't work around it: use another way to read the same files (your
  file-search or read tools), and say so in your notes.

## 0. Set up

Pick the output folder, `AUDIT`: somewhere **outside** the repositories you scan, so the audit never lands in a
client's code. If your environment has a folder for deliverables, use that. Put nothing else in it (no clones, no
copies of the client's files).

Install the pinned `qsaudit` release. The script checks the download against SHA-256 sums written into it, installs
nothing if they don't match, and prints the binary's path (it reuses a matching `qsaudit` already on `PATH`):

```bash
QS=$(sh scripts/install.sh) && "$QS" version      # Linux, macOS
AUDIT=../qsaudit-audit
```

```powershell
$QS = & powershell -ExecutionPolicy Bypass -File scripts\install.ps1; & $QS version   # Windows
$AUDIT = '..\qsaudit-audit'
```

`scripts/` is inside this skill's folder; run the script from there or give its full path. On Windows, write
`& $QS` where the commands below say `"$QS"`, and `$AUDIT` stays the same.

**If the download is blocked**, ask the user to install `qsaudit` (the version in this skill's `metadata`) from
github.com/dele-olaore/qsaudit/releases and set `QSAUDIT_BIN` to it, or build it with Go 1.22+:
`go install github.com/dele-olaore/qsaudit/cmd/qsaudit@<version>`. If there's no shell at all, follow
[references/no-shell.md](references/no-shell.md).

## 1. Scan

Use each repository's default branch (or the branch you were asked for), then:

```bash
"$QS" scan --client "<Client name>" --repo api=./api --repo mobile=./mobile-app --out "$AUDIT"
```

This writes `$AUDIT/findings.json` (for review) and `$AUDIT/cbom.json` (CycloneDX 1.6). Rescanning into the same
folder keeps your earlier decisions and anything you added by hand.

Matches in comments, sentences inside strings and page copy are marked `[text]`: they name an algorithm rather than
use it, and they don't count until you confirm one.

## 2. Review every finding in context

`"$QS" pending --findings "$AUDIT/findings.json"` lists what's open (add `--rule <id>` or `--status at-risk`). For
each finding, **open the file and read the surrounding code**, then record a decision:

```bash
"$QS" review --findings "$AUDIT/findings.json" --id <id> --decision confirmed --note "<what it protects, who calls it>" --by "<your name>"
```

- `--rule <id> --path <repo/dir/>` decides a group of identical cases at once, e.g. every match in docs.
- `--text` decides every open `[text]` finding at once, after you've read them: they are almost always false
  positives, but confirm any that is really configuration (a sentence-like string the code passes to a crypto API).
- Every `review` updates `cbom.json` too, so there's no need to rescan.

Decisions are `confirmed`, `false-positive` (a note is required) or `needs-human`. How to choose, with examples:
[references/decisions.md](references/decisions.md).

## 3. Look for what the patterns can't see

The scan finds evidence in files; some exposure only shows when you read. Work through
[references/manual-checks.md](references/manual-checks.md) (identity provider, where TLS really ends, mobile device
binding, vendors and HSMs, secrets handling) and record each thing you find, so it reaches the report, the backlog
and (with `--asset`) the CBOM:

```bash
"$QS" add --findings "$AUDIT/findings.json" --where "<repo/file, or live: what you looked at>" \
  --area <tls|token-signing|ssh|mobile|kms-hsm|keys-certs|app-crypto|libraries|hygiene> \
  --status <at-risk|upgrade|weak-classical|stop-gap|pq-ready|inventory> \
  --title "<what, in a few words>" --detail "<setting and value>" [--asset ECDSA-P256] \
  [--decision needs-human --note "<the open question>"] --by "<your name>"
```

Start `--where` with `live:` for anything read from a running system, so the report says how it was checked.

## 4. Draft the report

```bash
"$QS" report --findings "$AUDIT/findings.json" --out "$AUDIT/report-draft.md"
```

Add a short `## Engineer's notes` section at the end: the open `needs-human` questions (one line each, phrased so the
client or a cryptographer can answer), anything you could not access, and anything about the skill or tool that
didn't work. Regenerating the draft keeps this section, so run `report` again whenever decisions change.

## 5. Hand over

Check that `$AUDIT` holds exactly `report-draft.md`, `findings.json` and `cbom.json`, then tell the user: counts by
status, the top three backlog items, and the `needs-human` questions. **Don't send anything to the client
yourself.**

The reviewer resolves the open items and produces the final version with
`qsaudit report --final --signed-off-by "<name>" [--prepared-by "<firm>"]`, written to its own file. It refuses to
run until every finding has a decision, and it never includes the engineer's notes.

## What the statuses mean

| Status | Meaning |
|---|---|
| `at-risk` | 256-bit elliptic curves (P-256, X25519, Ed25519, secp256k1), EdDSA, DSA, old Diffie-Hellman |
| `upgrade` | RSA-2048, or RSA of unknown size |
| `stop-gap` | P-384, P-521, RSA-3072+: acceptable for now, still classical |
| `pq-ready` | ML-KEM, ML-DSA, SLH-DSA or hybrids in use |
| `weak-classical` | MD5, SHA-1, DES/3DES, RC4, TLS 1.0/1.1 |
| `inventory` | Worth knowing during migration (pinning, HSMs, key stores, libraries) |

A clean scan means "nothing found in these files", not "quantum-safe": say so in the hand-over.
