// Package audit finds cryptography in a client's repositories and turns it
// into a cryptographic bill of materials (CBOM) plus findings for review.
//
// The scan is deliberately simple and explainable: pattern rules over source
// and config files, real parsing for key and certificate files, and a list of
// known crypto libraries in dependency manifests. It is the evidence-gathering
// step. A YourEngineers engineer then reviews every finding in context
// (confirmed / false positive / needs a human), and a cryptographer signs off
// the report. Nothing here is a verdict on its own.
package audit

import "regexp"

// Status is how a finding stands against the NSA advisory of 1 Dec 2026 and
// the migration advice that followed. Kept in plain words for client reports.
type Status string

const (
	// AtRisk: 256-bit elliptic curves (P-256, X25519, Ed25519, secp256k1),
	// EdDSA, DSA and old Diffie-Hellman groups, i.e. what the advisory asks
	// owners to inventory and move away from.
	AtRisk Status = "at-risk"
	// Upgrade: RSA-2048 (or RSA of unknown size). Allowed for legacy, but
	// move to RSA-3072/P-384 now and post-quantum next.
	Upgrade Status = "upgrade"
	// StopGap: P-384, P-521, RSA-3072+. Acceptable for now; still classical.
	StopGap Status = "stop-gap"
	// PQReady: post-quantum or hybrid algorithms already in use.
	PQReady Status = "pq-ready"
	// WeakClassical: broken or deprecated for non-quantum reasons (MD5,
	// SHA-1, DES/3DES, RC4, TLS 1.0/1.1). Reported, but not the focus.
	WeakClassical Status = "weak-classical"
	// Inventory: worth knowing during migration (pinning, HSMs, key stores,
	// libraries), with no judgement on its own.
	Inventory Status = "inventory"
)

// StatusOrder ranks statuses for sorting: most urgent first.
var StatusOrder = map[Status]int{AtRisk: 0, Upgrade: 1, WeakClassical: 2, Inventory: 3, StopGap: 4, PQReady: 5}

// Area groups findings into the migration backlog a squad works through.
type Area string

const (
	AreaJWT     Area = "token-signing"
	AreaTLS     Area = "tls"
	AreaSSH     Area = "ssh"
	AreaMobile  Area = "mobile"
	AreaKMS     Area = "kms-hsm"
	AreaKeys    Area = "keys-certs"
	AreaCode    Area = "app-crypto"
	AreaLibrary Area = "libraries"
	AreaHygiene Area = "hygiene"
)

// AreaTitles are the client-facing names of the areas, in report order.
var AreaTitles = []struct {
	Area  Area
	Title string
}{
	{AreaJWT, "Token signing (JWT/JOSE)"},
	{AreaTLS, "TLS key exchange and configuration"},
	{AreaSSH, "SSH keys and configuration"},
	{AreaMobile, "Mobile device binding, key stores and pinning"},
	{AreaKMS, "Cloud KMS and HSM keys"},
	{AreaKeys, "Key and certificate files"},
	{AreaCode, "Application cryptography"},
	{AreaLibrary, "Cryptography libraries"},
	{AreaHygiene, "Classical hygiene (not quantum-related)"},
}

// Asset describes the algorithm a rule points at, for the CBOM. Name is the
// CBOM component name; leave it empty for rules that only inventory.
type Asset struct {
	Name      string `json:"name,omitempty"`
	Primitive string `json:"primitive,omitempty"` // CycloneDX: signature, key-agree, kem, pke, hash, block-cipher…
	Curve     string `json:"curve,omitempty"`
	Param     string `json:"parameter_set,omitempty"`
	// QLevel is the NIST post-quantum security level (0 = broken by a
	// quantum computer, -1 = unknown/not applicable).
	QLevel int `json:"nist_quantum_level"`
}

// Rule is one pattern. Rules are tried in order and only the first match on
// a line is kept, so specific rules come before general ones.
type Rule struct {
	ID     string
	Area   Area
	Status Status
	Title  string
	Re     *regexp.Regexp
	// Files limits the rule to file kinds ("code", "config", "iac", or an
	// exact base name like "sshd_config"). Empty = every text file.
	Files []string
	Asset Asset
	// PQ, if set, is looked for on the matching line and the next Window
	// lines; when found the finding becomes pq-ready (e.g. a TLS group list
	// that includes a hybrid).
	PQ     *regexp.Regexp
	Window int
	// PQTitle replaces Title when the PQ marker is found.
	PQTitle string
	Advice  string
}

var pqMarker = regexp.MustCompile(`(?i)mlkem|ml-kem|ml_kem|kyber|sntrup761|mldsa|ml-dsa|ml_dsa|\bPQ\b|-PQ-`)

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var (
	ecdsaP256 = Asset{Name: "ECDSA-P256", Primitive: "signature", Curve: "secp256r1", QLevel: 0}
	ecP256    = Asset{Name: "EC-P256", Primitive: "key-agree", Curve: "secp256r1", QLevel: 0}
	edAsset   = Asset{Name: "Ed25519", Primitive: "signature", Curve: "Ed25519", QLevel: 0}
	x25519    = Asset{Name: "X25519", Primitive: "key-agree", Curve: "Curve25519", QLevel: 0}
	secp256k1 = Asset{Name: "ECDSA-secp256k1", Primitive: "signature", Curve: "secp256k1", QLevel: 0}
	ecP384    = Asset{Name: "EC-P384", Primitive: "signature", Curve: "secp384r1", QLevel: 0}
	rsa2048   = Asset{Name: "RSA-2048", Primitive: "signature", Param: "2048", QLevel: 0}
	rsaAny    = Asset{Name: "RSA", Primitive: "signature", QLevel: 0}
	pqAny     = Asset{Name: "Post-quantum algorithm", Primitive: "kem", QLevel: -1}
)

const (
	adviceJWT256  = "Move token signing off ES256/EdDSA: ES384 or RS3072-class keys as a stop-gap, ML-DSA once your JOSE library and token consumers support it. Rotate keys and publish both in the JWKS during the change."
	adviceTLSPQ   = "Add the hybrid group X25519MLKEM768 (first in the list) so clients that support it get post-quantum key exchange; keep classical groups after it for older clients."
	adviceCurve   = "256-bit elliptic curves are what the advisory asks owners to move away from. Plan P-384 (stop-gap) or ML-KEM/ML-DSA (target), depending on what this code does."
	adviceRSA2048 = "RSA-2048 is legacy-only. Use RSA-3072 or P-384 for new keys now; plan ML-DSA/ML-KEM next."
	adviceMobile  = "Phone secure hardware (Secure Enclave, StrongBox) mostly supports P-256 only. Track platform post-quantum support and design device binding so the algorithm can change without re-enrolling every customer."
	adviceKMS     = "Create new KMS keys with P-384/RSA-3072 or, where the provider offers it, ML-DSA; plan rotation of existing 256-bit EC keys."
	adviceSSH     = "Upgrade OpenSSH to 10.6+ for mlkem768x25519-sha256 key exchange and plan host/user key rotation to ssh-mldsa44-ed25519."
	advicePin     = "Pinned keys must change when certificates move to new algorithms. Pin to a set that includes the next key, and plan app releases ahead of certificate rotation."
)

// Rules, most specific first.
var Rules = []Rule{
	// Post-quantum already in use: recorded first so its lines aren't
	// re-reported as classical.
	{ID: "pq-algorithm", Area: AreaCode, Status: PQReady, Title: "Post-quantum or hybrid algorithm",
		Re:    re(`(?i)\b(ML[-_]?KEM([-_]?(512|768|1024))?|ML[-_]?DSA([-_]?(44|65|87))?|SLH[-_]?DSA|Kyber\d*|Dilithium\d*|SPHINCS|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|sntrup761x25519-sha512|ssh-mldsa\w*|XWing|liboqs|oqs-provider)`),
		Asset: pqAny, Advice: "Already post-quantum or hybrid. Check the parameter set and that classical fallbacks are intended."},

	// Token signing.
	{ID: "jwt-es256", Area: AreaJWT, Status: AtRisk, Title: "JWT/JOSE signed with ES256 (P-256)", Files: []string{"code", "config"},
		Re: re(`\bES256\b`), Asset: ecdsaP256, Advice: adviceJWT256},
	{ID: "jwt-es256k", Area: AreaJWT, Status: AtRisk, Title: "JWT/JOSE signed with ES256K (secp256k1)", Files: []string{"code", "config"},
		Re: re(`\bES256K\b`), Asset: secp256k1, Advice: adviceJWT256},
	{ID: "jwt-eddsa", Area: AreaJWT, Status: AtRisk, Title: "JWT/JOSE signed with EdDSA", Files: []string{"code", "config"},
		Re: re(`["'\x60]EdDSA["'\x60]|\bAlgorithm\.EdDSA\b|JWSAlgorithm\.EdDSA`), Asset: edAsset, Advice: adviceJWT256},
	{ID: "jwt-es384", Area: AreaJWT, Status: StopGap, Title: "JWT/JOSE signed with ES384/ES512", Files: []string{"code", "config"},
		Re: re(`\bES(384|512)\b`), Asset: ecP384, Advice: "Acceptable stop-gap. Plan ML-DSA when your JOSE stack supports it."},
	{ID: "jwt-rsa", Area: AreaJWT, Status: Upgrade, Title: "JWT/JOSE signed with RSA (RS/PS)", Files: []string{"code", "config"},
		Re: re(`\b(RS|PS)(256|384|512)\b`), Asset: rsaAny, Advice: "Check the key size: RSA-3072+ is a stop-gap, RSA-2048 should be replaced. Plan ML-DSA."},

	// TLS configuration: the PQ check decides at-risk vs pq-ready.
	{ID: "tls-go-curveprefs", Area: AreaTLS, Status: AtRisk, Title: "Go TLS CurvePreferences set without a hybrid group", PQTitle: "Go TLS CurvePreferences includes a hybrid group", Files: []string{"code"},
		Re: re(`CurvePreferences\s*[:=]`), PQ: pqMarker, Window: 6,
		Advice: "Setting CurvePreferences replaces Go's default list, which since Go 1.24 includes X25519MLKEM768. Add tls.X25519MLKEM768 first, or remove the setting."},
	{ID: "tls-nginx-curves", Area: AreaTLS, Status: AtRisk, Title: "nginx ssl_ecdh_curve without a hybrid group", PQTitle: "nginx ssl_ecdh_curve includes a hybrid group", Files: []string{"config"},
		Re: re(`\bssl_ecdh_curve\b`), PQ: pqMarker, Advice: adviceTLSPQ},
	{ID: "tls-openssl-groups", Area: AreaTLS, Status: AtRisk, Title: "OpenSSL Groups/Curves set without a hybrid group", PQTitle: "OpenSSL Groups/Curves include a hybrid group", Files: []string{"config"},
		Re: re(`^\s*(Groups|Curves|groups|curves)\s*=`), PQ: pqMarker, Advice: adviceTLSPQ},
	{ID: "tls-java-groups", Area: AreaTLS, Status: AtRisk, Title: "Java TLS named groups set without a hybrid group", PQTitle: "Java TLS named groups include a hybrid group",
		Re: re(`jdk\.tls\.namedGroups|setNamedGroups\s*\(`), PQ: pqMarker, Window: 3, Advice: adviceTLSPQ},
	{ID: "tls-node-ecdhcurve", Area: AreaTLS, Status: AtRisk, Title: "Node.js ecdhCurve set without a hybrid group", PQTitle: "Node.js ecdhCurve includes a hybrid group", Files: []string{"code"},
		Re: re(`\becdhCurve\s*:`), PQ: pqMarker, Advice: adviceTLSPQ},
	{ID: "tls-envoy-curves", Area: AreaTLS, Status: AtRisk, Title: "Envoy ecdh_curves set without a hybrid group", PQTitle: "Envoy ecdh_curves include a hybrid group", Files: []string{"config"},
		Re: re(`\becdh_curves\s*:`), PQ: pqMarker, Window: 4, Advice: adviceTLSPQ},
	{ID: "tls-lb-policy", Area: AreaTLS, Status: Inventory, Title: "Cloud load balancer TLS policy", PQTitle: "Cloud load balancer uses a post-quantum TLS policy", Files: []string{"iac", "config"},
		Re: re(`\bssl_policy\s*=|\bSslPolicy\b|\bssl_policy:`), PQ: pqMarker,
		Advice: "Check whether your provider offers a post-quantum TLS policy for this load balancer and switch to it."},
	{ID: "tls-old-versions", Area: AreaHygiene, Status: WeakClassical, Title: "TLS 1.0/1.1 or SSLv3 enabled",
		Re:     re(`\bTLSv1(\.[01])?(\s|;|"|'|,|$)|\bSSLv3\b|\bVersionTLS1[01]\b|\bTLS1_[01]_VERSION\b`),
		Advice: "Disable TLS 1.0/1.1; TLS 1.3 is needed for hybrid post-quantum key exchange."},

	// SSH.
	{ID: "ssh-kex", Area: AreaSSH, Status: AtRisk, Title: "SSH KexAlgorithms without post-quantum key exchange", PQTitle: "SSH KexAlgorithms include post-quantum key exchange", Files: []string{"config", "sshd_config", "ssh_config"},
		Re: re(`^\s*KexAlgorithms\b`), PQ: pqMarker, Advice: adviceSSH},
	{ID: "ssh-keygen", Area: AreaSSH, Status: AtRisk, Title: "SSH key generated with a classical type",
		Re: re(`ssh-keygen\b[^\n]*-t\s+(ed25519|ecdsa|dsa)`), Asset: edAsset, Advice: adviceSSH},
	{ID: "ssh-keytype", Area: AreaSSH, Status: AtRisk, Title: "SSH key of a 256-bit elliptic-curve type",
		Re: re(`\b(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com)\b`), Asset: edAsset, Advice: adviceSSH},
	{ID: "ssh-dss", Area: AreaSSH, Status: AtRisk, Title: "SSH DSA key", Re: re(`\bssh-dss\b`), Asset: Asset{Name: "DSA", Primitive: "signature", QLevel: 0}, Advice: adviceSSH},

	// Cloud KMS and HSMs.
	{ID: "kms-aws-ec256", Area: AreaKMS, Status: AtRisk, Title: "AWS KMS key on a 256-bit curve", Files: []string{"iac", "config", "code"},
		Re: re(`\bECC_(NIST_P256|SECG_P256K1)\b`), Asset: ecdsaP256, Advice: adviceKMS},
	{ID: "kms-aws-ec384", Area: AreaKMS, Status: StopGap, Title: "AWS KMS key on P-384/P-521", Files: []string{"iac", "config", "code"},
		Re: re(`\bECC_NIST_P(384|521)\b`), Asset: ecP384, Advice: adviceKMS},
	{ID: "kms-aws-rsa2048", Area: AreaKMS, Status: Upgrade, Title: "AWS KMS RSA-2048 key", Files: []string{"iac", "config", "code"},
		Re: re(`\bRSA_2048\b`), Asset: rsa2048, Advice: adviceKMS},
	{ID: "kms-gcp-ec256", Area: AreaKMS, Status: AtRisk, Title: "Google Cloud KMS key on a 256-bit curve", Files: []string{"iac", "config", "code"},
		Re: re(`\bEC_SIGN_(P256|SECP256K1)_SHA256\b`), Asset: ecdsaP256, Advice: adviceKMS},
	{ID: "kms-gcp-rsa2048", Area: AreaKMS, Status: Upgrade, Title: "Google Cloud KMS RSA-2048 key", Files: []string{"iac", "config", "code"},
		Re: re(`\bRSA_(SIGN_(PSS|PKCS1)|DECRYPT_OAEP)_2048_\w+`), Asset: rsa2048, Advice: adviceKMS},
	{ID: "kms-azure-ec256", Area: AreaKMS, Status: AtRisk, Title: "Azure Key Vault key on a 256-bit curve", Files: []string{"iac"},
		Re: re(`(?i)\bcurve\s*=\s*"P-256K?"`), Asset: ecdsaP256, Advice: adviceKMS},
	{ID: "hsm-vendor", Area: AreaKMS, Status: Inventory, Title: "HSM / PKCS#11 use", Files: []string{"code", "config", "iac"},
		Re:     re(`(?i)\b(pkcs11|PKCS#11|CloudHSM|Luna(SA)?|nShield|Utimaco|Futurex|Atalla|SafeNet)\b`),
		Advice: "Ask the HSM vendor for its post-quantum firmware roadmap (ML-KEM/ML-DSA) and dates; HSM upgrades gate much of the rest."},

	// Mobile.
	{ID: "ios-secure-enclave", Area: AreaMobile, Status: AtRisk, Title: "iOS Secure Enclave / P-256 key", Files: []string{"code"},
		Re: re(`\b(kSecAttrTokenIDSecureEnclave|SecureEnclave\.P256|kSecAttrKeyTypeECSECPrimeRandom|P256\.(Signing|KeyAgreement))\b`), Asset: ecdsaP256, Advice: adviceMobile},
	{ID: "ios-curve25519", Area: AreaMobile, Status: AtRisk, Title: "iOS CryptoKit Curve25519 key", Files: []string{"code"},
		Re: re(`\bCurve25519\.(Signing|KeyAgreement)\b`), Asset: edAsset, Advice: adviceMobile},
	{ID: "android-keystore", Area: AreaMobile, Status: Inventory, Title: "Android Keystore key generation", Files: []string{"code"},
		Re: re(`\b(KeyGenParameterSpec|AndroidKeyStore|KEY_ALGORITHM_EC|setIsStrongBoxBacked)\b`), Advice: adviceMobile},
	{ID: "mobile-biometric", Area: AreaMobile, Status: Inventory, Title: "Biometric-bound key / login", Files: []string{"code", "config"},
		Re: re(`\b(BiometricPrompt\.CryptoObject|CryptoObject\(|LAContext|local_auth|react-native-biometrics)\b`), Advice: adviceMobile},
	{ID: "pinning", Area: AreaMobile, Status: Inventory, Title: "Certificate or public-key pinning",
		Re: re(`\b(CertificatePinner|pin-set|TrustKit|pinnedCertificates|ServerTrustManager|PinnedCertificatesTrustEvaluator|PublicKeysTrustEvaluator)\b|sha256/[A-Za-z0-9+/]{20,}={0,2}`), Advice: advicePin},

	// Curves and algorithms in application code and config.
	{ID: "ec-secp256k1", Area: AreaCode, Status: AtRisk, Title: "secp256k1 curve", Re: re(`(?i)\bsecp256k1\b`), Asset: secp256k1, Advice: adviceCurve},
	{ID: "ec-p256", Area: AreaCode, Status: AtRisk, Title: "P-256 elliptic curve",
		Re: re(`(?i)\b(secp256r1|prime256v1|P-?256|nistp256|NIST_P256)\b`), Asset: ecP256, Advice: adviceCurve},
	{ID: "ec-25519", Area: AreaCode, Status: AtRisk, Title: "Curve25519 / Ed25519 / Curve448",
		Re: re(`(?i)\b(ed25519|x25519|curve25519|ed448|x448)\b`), Asset: x25519, Advice: adviceCurve},
	{ID: "ec-p384", Area: AreaCode, Status: StopGap, Title: "P-384/P-521 elliptic curve",
		Re: re(`(?i)\b(secp384r1|secp521r1|P-?384|P-?521|nistp384|nistp521)\b`), Asset: ecP384, Advice: "Acceptable stop-gap. Plan the move to ML-KEM/ML-DSA."},
	{ID: "dh-old", Area: AreaCode, Status: AtRisk, Title: "Finite-field Diffie-Hellman group",
		Re:    re(`(?i)\b(modp(768|1024|1536|2048)|diffie-hellman-group(1|14)-sha(1|256)|ffdhe2048|dhparam\b[^\n]*\b(1024|2048))\b`),
		Asset: Asset{Name: "DH", Primitive: "key-agree", QLevel: 0}, Advice: "The advisory names deprecated Diffie-Hellman groups. Replace with hybrid ML-KEM key exchange."},
	{ID: "dsa", Area: AreaCode, Status: AtRisk, Title: "DSA signatures", Files: []string{"code"},
		Re: re(`"DSA"|'DSA'|\bDSA\.generate\b|\bdsa\.GenerateKey\b`), Asset: Asset{Name: "DSA", Primitive: "signature", QLevel: 0}, Advice: "DSA is named in the advisory. Replace with ML-DSA (or P-384 as a stop-gap)."},
	{ID: "rsa-2048", Area: AreaCode, Status: Upgrade, Title: "RSA-2048 (or smaller) key",
		Re:    re(`(?i)(\brsa[^\n]{0,60}?\b(1024|2048)\b|\b(1024|2048)\b[^\n]{0,30}\brsa\b|modulusLength\s*:\s*(1024|2048)\b|\binitialize\(\s*(1024|2048)\s*\))`),
		Asset: rsa2048, Advice: adviceRSA2048},
	{ID: "ec-unspecified", Area: AreaCode, Status: Inventory, Title: "Elliptic-curve crypto, curve not on this line", Files: []string{"code"},
		Re: re(`\b(ECDSA|ECDH|ECDHE|ecdsa\.GenerateKey|getInstance\(\s*"EC")\b`), Advice: "Find which curve is used (the default is often P-256)."},

	// Classical hygiene: not quantum, but a reviewer will ask.
	{ID: "weak-hash-cipher", Area: AreaHygiene, Status: WeakClassical, Title: "MD5, SHA-1, DES/3DES or RC4", Files: []string{"code", "config"},
		Re:     re(`(?i)\b(md5|sha-?1|rc4|3des|tripledes|desede|des-ede3?)\b|\bDES\b`),
		Advice: "Not a quantum issue, but broken or deprecated. Check whether it protects anything (checksums and cache keys are fine)."},
}
