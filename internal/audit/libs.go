package audit

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

// Known cryptography libraries, by package name as it appears in manifests.
// Status is Inventory unless the library is itself post-quantum. The note
// tells the reviewer what to check in the code that uses it.
var knownLibs = map[string]struct {
	Note   string
	Status Status
}{
	// JavaScript / TypeScript
	"jsonwebtoken":              {"JWT signing: check which algorithms are used (ES256/EdDSA are at risk).", Inventory},
	"jose":                      {"JOSE/JWT: check algorithms and key types.", Inventory},
	"node-jose":                 {"JOSE/JWT: check algorithms and key types.", Inventory},
	"jwks-rsa":                  {"Fetches JWKS keys: token consumers must accept new key types during migration.", Inventory},
	"express-jwt":               {"JWT verification: check accepted algorithms.", Inventory},
	"passport-jwt":              {"JWT verification: check accepted algorithms.", Inventory},
	"node-forge":                {"General crypto/PKI: check key types generated and accepted.", Inventory},
	"elliptic":                  {"Elliptic-curve library (commonly secp256k1/P-256/Ed25519).", Inventory},
	"tweetnacl":                 {"Curve25519/Ed25519 primitives.", Inventory},
	"@noble/curves":             {"Elliptic-curve primitives: check which curves.", Inventory},
	"@noble/ed25519":            {"Ed25519 signatures.", Inventory},
	"@noble/secp256k1":          {"secp256k1 signatures.", Inventory},
	"@noble/post-quantum":       {"Post-quantum (ML-KEM/ML-DSA/SLH-DSA) primitives.", PQReady},
	"openpgp":                   {"OpenPGP: check key types (Curve25519 is the default in v6).", Inventory},
	"node-rsa":                  {"RSA: check key sizes.", Inventory},
	"ssh2":                      {"SSH client/server: check key exchange and host key types.", Inventory},
	"@aws-sdk/client-kms":       {"AWS KMS: check key specs used for signing/encryption.", Inventory},
	"@google-cloud/kms":         {"Cloud KMS: check key algorithms.", Inventory},
	"@azure/keyvault-keys":      {"Key Vault: check key types and curves.", Inventory},
	"react-native-keychain":     {"Mobile key storage: check key types for device binding.", Inventory},
	"react-native-ssl-pinning":  {"Certificate pinning: plan pins around certificate key changes.", Inventory},
	"react-native-biometrics":   {"Biometric-bound keys (usually P-256 in secure hardware).", Inventory},
	"expo-local-authentication": {"Biometric login: check what key it unlocks.", Inventory},
	// Java / Kotlin
	"bcprov-jdk18on":              {"Bouncy Castle: recent versions include ML-KEM/ML-DSA; check what is used.", Inventory},
	"bcprov-jdk15on":              {"Bouncy Castle (old line, unmaintained): upgrade to bcprov-jdk18on for post-quantum.", Inventory},
	"bcpkix-jdk18on":              {"Bouncy Castle PKIX: certificate handling.", Inventory},
	"nimbus-jose-jwt":             {"JOSE/JWT: check JWSAlgorithm/JWEAlgorithm values.", Inventory},
	"jjwt":                        {"JWT: check SignatureAlgorithm values.", Inventory},
	"jjwt-api":                    {"JWT: check signature algorithms.", Inventory},
	"java-jwt":                    {"JWT (Auth0): check Algorithm.ECDSA256 / RSA usage.", Inventory},
	"jose4j":                      {"JOSE/JWT: check algorithms.", Inventory},
	"tink":                        {"Google Tink: check key templates (ECDSA_P256 is common).", Inventory},
	"okhttp":                      {"HTTP client: check for CertificatePinner pins.", Inventory},
	"spring-security-oauth2-jose": {"Spring JWT: check JWS algorithms and JWKS keys.", Inventory},
	"liboqs-java":                 {"Open Quantum Safe bindings.", PQReady},
	// Go
	"golang.org/x/crypto":                    {"Go extended crypto (SSH, curve25519, …): check usage.", Inventory},
	"github.com/cloudflare/circl":            {"Cloudflare CIRCL: includes post-quantum KEMs and signatures.", PQReady},
	"github.com/golang-jwt/jwt/v5":           {"JWT: check SigningMethod values.", Inventory},
	"github.com/golang-jwt/jwt/v4":           {"JWT: check SigningMethod values.", Inventory},
	"github.com/lestrrat-go/jwx/v2":          {"JOSE/JWT: check algorithms.", Inventory},
	"github.com/go-jose/go-jose/v4":          {"JOSE: check algorithms.", Inventory},
	"github.com/open-quantum-safe/liboqs-go": {"Open Quantum Safe bindings.", PQReady},
	// Python
	"cryptography":  {"pyca/cryptography: check curves (ec.SECP256R1, Ed25519) and RSA sizes.", Inventory},
	"pyjwt":         {"JWT: check algorithms.", Inventory},
	"python-jose":   {"JOSE/JWT: check algorithms.", Inventory},
	"jwcrypto":      {"JOSE: check algorithms.", Inventory},
	"pycryptodome":  {"General crypto: check algorithms.", Inventory},
	"pycryptodomex": {"General crypto: check algorithms.", Inventory},
	"ecdsa":         {"Pure-Python ECDSA: check curves.", Inventory},
	"pynacl":        {"Curve25519/Ed25519 primitives.", Inventory},
	"paramiko":      {"SSH: check key types.", Inventory},
	"authlib":       {"OAuth/JOSE: check algorithms.", Inventory},
	"liboqs-python": {"Open Quantum Safe bindings.", PQReady},
	// PHP
	"firebase/php-jwt":        {"JWT: check algorithms.", Inventory},
	"lcobucci/jwt":            {"JWT: check signers.", Inventory},
	"web-token/jwt-framework": {"JOSE: check algorithms.", Inventory},
	"phpseclib/phpseclib":     {"General crypto/SSH: check key types.", Inventory},
	"paragonie/sodium_compat": {"libsodium (Curve25519/Ed25519).", Inventory},
	// Dart / Flutter
	"pointycastle":             {"General crypto: check curves and RSA sizes.", Inventory},
	"dart_jsonwebtoken":        {"JWT: check algorithms.", Inventory},
	"local_auth":               {"Biometric login: check what key it unlocks.", Inventory},
	"flutter_secure_storage":   {"Secure storage: check key types.", Inventory},
	"http_certificate_pinning": {"Certificate pinning: plan pins around key changes.", Inventory},
	// iOS pods / Ruby
	"CryptoSwift": {"General crypto: check algorithms.", Inventory},
	"TrustKit":    {"Public-key pinning: plan pins around key changes.", Inventory},
	"JOSESwift":   {"JOSE: check algorithms.", Inventory},
	"jwt":         {"JWT: check algorithms.", Inventory},
	"rbnacl":      {"libsodium (Curve25519/Ed25519).", Inventory},
}

var manifestNames = map[string]bool{
	"package.json": true, "composer.json": true, "go.mod": true, "pom.xml": true, "build.gradle": true,
	"build.gradle.kts": true, "pyproject.toml": true, "Pipfile": true, "pubspec.yaml": true, "Podfile": true,
	"Gemfile": true, "setup.py": true, "setup.cfg": true,
}

func isManifest(rel string) bool {
	base := filepath.Base(rel)
	return manifestNames[base] || strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

var (
	goModLine   = regexp.MustCompile(`(?m)^\s*(?:require\s+)?([\w.\-/]+)\s+(v[\w.\-+]+)`)
	pomArtifact = regexp.MustCompile(`<artifactId>\s*([\w.\-]+)\s*</artifactId>(?:\s*<version>\s*([^<]+?)\s*</version>)?`)
	gradleDep   = regexp.MustCompile(`["']([\w.\-]+):([\w.\-]+):([\w.\-+$]+)["']`)
	pyReq       = regexp.MustCompile(`(?mi)^\s*["']?([a-z0-9][\w.\-]*)(?:\[[^\]]*\])?\s*([<>=~!]=?\s*[\w.*]+)?`)
	yamlDep     = regexp.MustCompile(`(?m)^\s{2,}([a-z0-9_]+):\s*\^?([\w.\-+]*)`)
	podDep      = regexp.MustCompile(`(?m)^\s*(?:pod|gem)\s+['"]([\w.\-/]+)['"](?:\s*,\s*['"]([^'"]+)['"])?`)
)

func libraryFindings(repo, rel string, data []byte) []Finding {
	type dep struct{ name, version string }
	var deps []dep
	base := filepath.Base(rel)
	switch {
	case base == "package.json" || base == "composer.json":
		var m map[string]json.RawMessage
		if json.Unmarshal(data, &m) == nil {
			for _, key := range []string{"dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "require", "require-dev"} {
				var ds map[string]string
				if json.Unmarshal(m[key], &ds) == nil {
					for n, v := range ds {
						deps = append(deps, dep{n, v})
					}
				}
			}
		}
	case base == "go.mod":
		for _, m := range goModLine.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{m[1], m[2]})
		}
	case base == "pom.xml":
		for _, m := range pomArtifact.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{m[1], m[2]})
		}
	case strings.HasPrefix(base, "build.gradle"):
		for _, m := range gradleDep.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{m[2], m[3]})
		}
	case base == "pubspec.yaml":
		for _, m := range yamlDep.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{m[1], m[2]})
		}
	case base == "Podfile" || base == "Gemfile":
		for _, m := range podDep.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{m[1], m[2]})
		}
	default: // Python: requirements*.txt, pyproject.toml, Pipfile, setup.*
		for _, m := range pyReq.FindAllStringSubmatch(string(data), -1) {
			deps = append(deps, dep{strings.ToLower(m[1]), strings.TrimSpace(m[2])})
		}
	}

	var out []Finding
	seen := map[string]bool{}
	for _, d := range deps {
		lib, ok := knownLibs[d.name]
		if !ok || seen[d.name] {
			continue
		}
		seen[d.name] = true
		title := "Library " + d.name
		if d.version != "" {
			title += " " + d.version
		}
		f := Finding{
			Rule: "library", Area: AreaLibrary, Status: lib.Status, Title: title, Repo: repo, File: rel,
			Detail: d.name + "@" + d.version, Asset: Asset{QLevel: -1}, Advice: lib.Note,
		}
		f.ID = findingID(f)
		out = append(out, f)
	}
	return out
}
