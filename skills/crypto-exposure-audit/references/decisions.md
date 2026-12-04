# Deciding a finding

Open the file, read the code around the line (who calls it, what the key or token protects, whether it runs in
production), then pick one decision. Every decision carries `--by "<your name>"`; a note is required for
`false-positive` and strongly advised for the others.

## confirmed: real cryptographic use

The code (or configuration) really uses the algorithm. Say **what it protects** and **anything that limits the fix**:

- "Signs customer session JWTs (ES256); mobile app and web both verify them"
- "TLS listener on the internal payments service; client certificates from the bank's CA"
- "Third party requires RS256 for webhook signatures: can't change on our side alone"
- "Vendor SDK, not our code: goes on the vendor questionnaire"
- "Test fixture only, but the same curve is used in `auth/keys.go`" (then confirm the real one too)

## false-positive: not cryptography in use (note required)

- Text that names an algorithm without using it: UI copy, documentation, comments, error messages, changelogs.
- Hashes that aren't security: MD5/SHA-1 for checksums, cache keys, ETags, de-duplication, Git object ids.
- Tests that assert an old algorithm is **rejected** ("refuses RS256 tokens").
- Generated or vendored files that aren't built or shipped (say how you know).

Decide groups at once only after reading a sample of them: `--rule <id> --path <repo/dir/>` for one rule under one
folder, `--text` for every open `[text]` finding.

## needs-human: the answer isn't in the repository

Use it, with the open question as the note, when:

- the real setting lives elsewhere (load balancer, CDN, identity provider, HSM, cloud console) and you weren't asked
  to read it;
- it depends on a vendor's behaviour or a contract ("does the card processor accept P-384?");
- a regulation or a client policy decides it;
- you're not sure. An honest `needs-human` is worth more than a confident wrong `confirmed`.

Phrase the note so the client or a cryptographer can answer it in one line: "Which algorithm does Keycloak realm
`customers` sign access tokens with?", not "check auth".
