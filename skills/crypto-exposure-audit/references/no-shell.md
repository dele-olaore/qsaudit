# Without a shell

If you can't run commands (no terminal tool, or the user won't allow it), you can't run `qsaudit`, but you can still
do a useful first pass by reading. Tell the user plainly that this is a **manual inventory, not a scan**: it will miss
things the scanner finds (key files it parses, dependency manifests, every pattern rule), so it shouldn't be used as
the audit itself.

1. **Ask the user** to run the scan instead if they can. The commands are in SKILL.md; they need only the release
   binary from github.com/dele-olaore/qsaudit/releases. They can share `findings.json` with you, and you can do
   step 2 (review) by reading the files each finding points at.
2. Otherwise, **search the repositories** with your file-search tools for:
   - token signing: `RS256`, `ES256`, `EdDSA`, `HS256`, `jwt.sign`, `jwks`, `alg:`;
   - TLS and SSH: `ssl_protocols`, `ssl_ciphers`, `min_tls_version`, `TLSv1`, `ssl_ecdh_curve`, `ssh-rsa`,
     `ssh-ed25519`, `KexAlgorithms`;
   - curves and keys: `P-256`, `prime256v1`, `secp256k1`, `X25519`, `Ed25519`, `RSA_2048`, `2048`, `ECC_NIST`;
   - legacy and post-quantum: `MD5`, `SHA1`, `DES`, `RC4`, `ML-KEM`, `ML-DSA`, `Kyber`, `Dilithium`, `SLH-DSA`;
   - files: `*.pem`, `*.key`, `*.crt`, `*.p12`, `*.jks` (note the path and type only; never open or copy key
     material).
3. **Read each hit in context** and decide it as in [decisions.md](decisions.md). Then go through
   [manual-checks.md](manual-checks.md).
4. **Write the result** as a table (where, area, status, what it protects, decision, note) using the statuses in
   SKILL.md, followed by the open questions. Title it "Manual crypto inventory (not a qsaudit scan)".
