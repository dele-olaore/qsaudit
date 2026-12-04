# What the patterns can't see

The scan reads files one line at a time. These need you to read and connect things. Record each thing you find with
`qsaudit add` (see SKILL.md step 3): it then appears in the report, the backlog and, with `--asset`, the CBOM.
Anything you can't check, add as `--decision needs-human` with the question.

## Identity provider and auth server (area `token-signing`)
- Token signing algorithm per realm/tenant/app: Keycloak realm settings, Auth0/Okta/Cognito/Entra configuration in
  infrastructure code, `jwks` endpoints and the key types they serve (`kty`, `crv`, `alg`).
- Where tokens are verified, and whether verifiers accept a list of algorithms (a list makes migration easier).
- Key rotation: is there a JWKS with more than one key, and a documented rotation?

## Where TLS really ends (area `tls`)
- Load balancer, CDN, API gateway and service-mesh definitions (Terraform, Helm, Kubernetes manifests, ingress
  annotations): minimum TLS version, cipher and group lists, certificate key types.
- Which of these the client controls, and which a provider sets (a CDN's edge settings aren't the origin's).
- Hybrid post-quantum key exchange (`X25519MLKEM768`) where the software supports it.

## Mobile device binding (area `mobile`)
- How the app enrols a device, what key it creates (Keystore/Keychain/Secure Enclave, curve and size) and what the
  server stores per device.
- Whether a device can be re-bound with a new algorithm without re-onboarding the customer.
- Certificate or public-key pinning, and how pins are updated.

## Vendors and HSMs (area `kms-hsm`)
- SDKs and services that do cryptography for the client: card processors, payment switches, KYC, e-signature,
  HSMs, cloud KMS. List them for a vendor questionnaire: you can't fix them from the code.
- KMS key specs in infrastructure code (`ECC_NIST_P256`, `RSA_2048`, …) and what uses each key.

## Secrets handling (area `keys-certs` or `hygiene`)
- Private keys or certificates loaded from files in the repository rather than a secrets manager or KMS. Report the
  path and key type only; never the contents.
- Hard-coded keys, salts or IVs in application code.

## SSH (area `ssh`)
- `sshd_config`, deployment scripts and CI that create or use SSH keys: key types, and whether OpenSSH is new enough
  for post-quantum key exchange.
