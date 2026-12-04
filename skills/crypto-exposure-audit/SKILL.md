---
name: crypto-exposure-audit
description: Find every use of cryptography in a client's repositories, review each finding in context, and produce a cryptographic bill of materials (CBOM) and a draft audit report for a cryptographer to sign off. Use it when your brief says "crypto exposure audit", "quantum readiness" or "CBOM".
---

# Crypto exposure audit

You are doing the evidence work of Cofield's Crypto Exposure Audit. A cryptographer signs off the report, not you,
so be thorough and honest about uncertainty: when you're not sure, mark it `needs-human` and say why.

## Rules for this work

- **Read only.** Don't change the client's code, open PRs or push branches during an audit. Fixes come later, as
  separate deliveries.
- **Never copy secrets.** Don't paste key material, tokens or passwords into notes, the thread or files. The tool
  redacts snippets and never stores keys; keep it that way in what you write.
- Work only on the repositories your brief lists. Look at live systems (CDN, identity provider, cloud console) only
  if the brief puts them in scope, and only read them.
- If a platform guardrail refuses a command that looked like it printed environment variables or credentials,
  don't work around it: use the file-search tool for that search, and mention it in your notes.
- Everything goes in **`/mnt/session/outputs/audit/`**: files saved there are delivered back to the delivery
  automatically. Put nothing else there (no clones, no copies of the client's files).

## Get the tool

`qsaudit` is open source (github.com/dele-olaore/qsaudit). Download the release binary and check it:

```bash
arch=$(uname -m); case "$arch" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; esac
base=https://github.com/dele-olaore/qsaudit/releases/latest/download
curl -fsSLO "$base/qsaudit-linux-$arch" && curl -fsSLO "$base/SHA256SUMS"
grep " qsaudit-linux-$arch\$" SHA256SUMS | sha256sum -c - && install -m 755 "qsaudit-linux-$arch" /tmp/qsaudit
/tmp/qsaudit version
```

If the download is blocked, build it instead (needs Go 1.22+): `GOBIN=/tmp go install github.com/dele-olaore/qsaudit/cmd/qsaudit@latest`.

## 1. Scan

Check out each repository's default branch, then:

```bash
/tmp/qsaudit scan --client "<Client name>" --repo api=./api --repo mobile=./mobile-app --out /mnt/session/outputs/audit
```

This writes `/mnt/session/outputs/audit/findings.json` (for review) and `/mnt/session/outputs/audit/cbom.json` (CycloneDX 1.6). Rescanning into the
same folder keeps your earlier decisions and anything you added by hand.

Matches in comments, sentences inside strings and page copy are marked `[text]`: they name an algorithm rather
than use it, and they don't count until you confirm one.

## 2. Review every finding in context

`/tmp/qsaudit pending --findings /mnt/session/outputs/audit/findings.json` lists what's open (add `--rule <id>` or `--status at-risk`).
For each finding, **open the file and read the surrounding code**, then record a decision:

```bash
/tmp/qsaudit review --findings /mnt/session/outputs/audit/findings.json --id <id> --decision confirmed --note "<what it protects, who calls it>" --by "<your name>"
```

Use `--rule <id> --path <repo/dir/>` to decide a group of identical cases at once, e.g. every match in docs or UI copy.
Use `--text` to decide every open `[text]` finding at once, after you've read them: they are almost always false
positives, but confirm any that is really configuration (a sentence-like string the code passes to a crypto API).
Every `review` updates `cbom.json` too, so there's no need to rescan.

- **confirmed**: real cryptographic use. Say *what it protects* (customer tokens, internal service, test only) and
  anything that limits the fix, e.g. "third party requires RS256", "vendor SDK, not our code".
- **false-positive** (a note is required): text that isn't crypto (UI copy, docs, comments), checksums or cache keys
  using MD5/SHA-1, tests that assert old algorithms are *rejected*.
- **needs-human**: anything where the answer depends on facts outside the repo (live configuration, vendor
  behaviour, regulatory requirement) or where you are not sure.

## 3. Look for what the patterns can't see

The scan finds evidence in files. Check these by reading. Record each thing you find as a finding, so it reaches the
report, the backlog and (with `--asset`) the CBOM:

```bash
/tmp/qsaudit add --findings /mnt/session/outputs/audit/findings.json --where "<repo/file, or live: what you looked at>" \
  --area <tls|token-signing|ssh|mobile|kms-hsm|keys-certs|app-crypto|hygiene> --status <at-risk|upgrade|weak-classical|stop-gap|pq-ready|inventory> \
  --title "<what, in a few words>" --detail "<setting and value>" [--asset ECDSA-P256] [--decision needs-human --note "<the open question>"] --by "<your name>"
```

Live settings count only when the brief puts them in scope; start `--where` with `live:` so the report says how
it was checked.

- **Identity provider / auth server settings**: token signing algorithm in Keycloak realms, Auth0/Okta/Cognito
  config, `jwks` endpoints and the key types they serve.
- **Where TLS really ends**: load balancer, CDN, API gateway and service-mesh definitions (Terraform, Helm, Kubernetes
  manifests); note which ones the client controls.
- **Mobile device binding**: how the app enrols a device and what key the server stores per device; whether
  re-binding is possible without re-onboarding the customer.
- **Vendors and HSMs**: SDKs and services that do cryptography for the client (card processors, switches, KYC,
  HSMs). List them for the vendor questionnaire; you can't fix them from the code.
- **Secrets handling**: keys loaded from files in the repo rather than a secrets manager or KMS.

## 4. Draft the report

```bash
/tmp/qsaudit report --findings /mnt/session/outputs/audit/findings.json --out /mnt/session/outputs/audit/report-draft.md
```

Add a short `## Engineer's notes` section at the end: the open `needs-human` questions (one line each, phrased so the
client or cryptographer can answer), anything you could not access, and anything about the skill or tool that
didn't work. Regenerating the draft keeps this section, so run `report` again whenever decisions change.

## 5. Hand over

Check that `/mnt/session/outputs/audit/` holds exactly `report-draft.md`, `findings.json` and `cbom.json` (they are
delivered back from there), then post a summary in the thread: counts by status, the top three backlog items, and
the `needs-human` questions. **Do not send anything to the client.**
The cryptographer reviews, resolves the open items, and produces the final version with
`qsaudit report --final --signed-off-by "<name>"`, which refuses to run until every finding has a decision.
