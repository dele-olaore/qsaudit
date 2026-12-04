package audit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sshStr(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

// fixtureRepo builds a small "client" repository. Keys are generated here
// rather than committed, so no private key ever sits in this repo.
func fixtureRepo(t *testing.T) (root, privPEMBody string) {
	root = t.TempDir()
	write(t, root, "api/auth.ts", "export const sign = (p) => jwt.sign(p, key, { algorithm: 'ES256' });\n")
	write(t, root, "api/test/auth.test.ts", "expect(header.alg).toBe('ES256');\n")
	write(t, root, "api/token.go", "var demo = \"eyJhbGciOiJFUzI1NiJ9abcdefghijklmnop1234567890\" // ES256 sample\n")
	write(t, root, "server/main.go", "cfg := &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},\n}\n")
	write(t, root, "server/pq.go", "cfg := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t},\n}\n")
	write(t, root, "deploy/nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519:prime256v1;\n")
	write(t, root, "deploy/sshd_config", "KexAlgorithms curve25519-sha256\n")
	write(t, root, "infra/kms.tf", "resource \"aws_kms_key\" \"jwt\" {\n  customer_master_key_spec = \"ECC_NIST_P256\"\n}\nresource \"aws_kms_key\" \"old\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n")
	write(t, root, "android/Binding.kt", "val spec = KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)\n    .setAlgorithmParameterSpec(ECGenParameterSpec(\"secp256r1\"))\n")
	write(t, root, "ios/Binding.swift", "let key = try SecureEnclave.P256.Signing.PrivateKey()\n")
	write(t, root, "package.json", `{"dependencies":{"jsonwebtoken":"^9.0.2","@noble/post-quantum":"0.2.1","left-pad":"1.0.0"}}`)
	// Must be skipped: dependencies and lock files.
	write(t, root, "node_modules/lib/index.js", "alg: 'ES256'\n")
	write(t, root, "package-lock.json", `{"integrity":"sha1-abc"}`)

	// A P-256 certificate.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "api.client.ng"}, NotBefore: now, NotAfter: now.AddDate(1, 0, 0)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ek.PublicKey, ek)
	write(t, root, "certs/api.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))

	// A committed RSA-2048 private key.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	privDER := x509.MarshalPKCS1PrivateKey(rk)
	write(t, root, "certs/dev.key", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER})))
	privPEMBody = base64.StdEncoding.EncodeToString(privDER)[100:140]

	// OpenSSH keys: an Ed25519 public key, an RSA-3072 public key, and an
	// Ed25519 private key in OpenSSH format (only the header is realistic).
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edBlob := append(sshStr([]byte("ssh-ed25519")), sshStr(edPub)...)
	write(t, root, "ops/id_ed25519.pub", "ssh-ed25519 "+base64.StdEncoding.EncodeToString(edBlob)+" ops@client\n")
	rk3, _ := rsa.GenerateKey(rand.Reader, 3072)
	rsaBlob := append(sshStr([]byte("ssh-rsa")), sshStr(big.NewInt(int64(rk3.E)).Bytes())...)
	rsaBlob = append(rsaBlob, sshStr(append([]byte{0}, rk3.N.Bytes()...))...)
	write(t, root, "ops/deploy.pub", "ssh-rsa "+base64.StdEncoding.EncodeToString(rsaBlob)+" deploy\n")
	osh := []byte("openssh-key-v1\x00")
	osh = append(osh, sshStr([]byte("none"))...)
	osh = append(osh, sshStr([]byte("none"))...)
	osh = append(osh, sshStr(nil)...)
	osh = binary.BigEndian.AppendUint32(osh, 1)
	osh = append(osh, sshStr(edBlob)...)
	write(t, root, "ops/id_ed25519", string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: osh})))
	return root, privPEMBody
}

func byRuleFile(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		m[f.Rule+" "+f.File] = f
	}
	return m
}

func TestScanFindsWhatMatters(t *testing.T) {
	root, _ := fixtureRepo(t)
	res, err := Scan("Client", [][2]string{{"app", root}}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	got := byRuleFile(res.Findings)
	want := []struct {
		key    string
		status Status
	}{
		{"jwt-es256 api/auth.ts", AtRisk},
		{"jwt-es256 api/test/auth.test.ts", AtRisk},
		{"jwt-es256 api/token.go", AtRisk},
		{"tls-go-curveprefs server/main.go", AtRisk},
		{"tls-go-curveprefs server/pq.go", PQReady},
		{"tls-old-versions deploy/nginx.conf", WeakClassical},
		{"tls-nginx-curves deploy/nginx.conf", AtRisk},
		{"ssh-kex deploy/sshd_config", AtRisk},
		{"kms-aws-ec256 infra/kms.tf", AtRisk},
		{"kms-aws-rsa2048 infra/kms.tf", Upgrade},
		{"android-keystore android/Binding.kt", Inventory},
		{"ec-p256 android/Binding.kt", AtRisk},
		{"ios-secure-enclave ios/Binding.swift", AtRisk},
		{"cert certs/api.crt", AtRisk},
		{"private-key certs/dev.key", Upgrade},
		{"ssh-public-key ops/id_ed25519.pub", AtRisk},
		{"ssh-public-key ops/deploy.pub", StopGap},
		{"private-key ops/id_ed25519", AtRisk},
	}
	for _, w := range want {
		f, ok := got[w.key]
		if !ok {
			t.Errorf("missing finding %q", w.key)
			continue
		}
		if f.Status != w.status {
			t.Errorf("%s: status %s, want %s (%s)", w.key, f.Status, w.status, f.Title)
		}
	}
	if !got["jwt-es256 api/test/auth.test.ts"].Test || got["jwt-es256 api/auth.ts"].Test {
		t.Error("test-code flag wrong")
	}
	if d := got["ssh-public-key ops/deploy.pub"].Detail; d != "ssh-rsa RSA-3072" {
		t.Errorf("RSA size from SSH blob: %q", d)
	}
	if d := got["private-key ops/id_ed25519"].Detail; d != "ssh-ed25519" {
		t.Errorf("OpenSSH private key type: %q", d)
	}
	if d := got["cert certs/api.crt"].Detail; !strings.Contains(d, "api.client.ng") || !strings.Contains(d, "ECDSA P-256") {
		t.Errorf("cert detail: %q", d)
	}

	// Libraries: known ones only, PQ library marked pq-ready.
	if f := got["library package.json"]; f.Rule == "" {
		t.Error("no library findings")
	}
	libs := map[string]Status{}
	for _, f := range res.Findings {
		if f.Rule == "library" {
			libs[f.Detail] = f.Status
		}
	}
	if libs["jsonwebtoken@^9.0.2"] != Inventory || libs["@noble/post-quantum@0.2.1"] != PQReady || len(libs) != 2 {
		t.Errorf("libraries: %v", libs)
	}

	for _, f := range res.Findings {
		if strings.HasPrefix(f.File, "node_modules/") || f.File == "package-lock.json" {
			t.Errorf("should be skipped: %s %s", f.Rule, f.File)
		}
	}
}

func TestNoSecretsInOutput(t *testing.T) {
	root, keyBody := fixtureRepo(t)
	res, _ := Scan("Client", [][2]string{{"app", root}}, nil, now)
	b, _ := json.Marshal(res)
	out := string(b)
	if strings.Contains(out, keyBody) {
		t.Fatal("findings contain private key material")
	}
	if strings.Contains(out, "abcdefghijklmnop1234567890") {
		t.Fatal("token-like string not redacted")
	}
	f := byRuleFile(res.Findings)["jwt-es256 api/token.go"]
	if !strings.Contains(f.Snippet, "[redacted]") {
		t.Errorf("snippet = %q", f.Snippet)
	}
	if f := byRuleFile(res.Findings)["private-key certs/dev.key"]; f.Snippet != "" {
		t.Errorf("private key finding has a snippet: %q", f.Snippet)
	}
}

func TestGitIgnoredFilesSkipped(t *testing.T) {
	root, _ := fixtureRepo(t)
	write(t, root, ".gitignore", "*.key\n")
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git unavailable: %v %s", err, out)
		}
	}
	res, _ := Scan("Client", [][2]string{{"app", root}}, nil, now)
	got := byRuleFile(res.Findings)
	if _, ok := got["private-key certs/dev.key"]; ok {
		t.Error("git-ignored key reported as part of the repository")
	}
	if _, ok := got["jwt-es256 api/auth.ts"]; !ok {
		t.Error("tracked files must still be scanned")
	}
}

func TestReviewFlow(t *testing.T) {
	root, _ := fixtureRepo(t)
	res, _ := Scan("Client", [][2]string{{"app", root}}, nil, now)

	// Bulk decisions need a scope; a false positive needs a reason.
	if n, _ := Decide(res, Selector{}, Confirmed, "", "me"); n != 0 {
		t.Fatal("empty selector must match nothing")
	}
	if _, err := Decide(res, Selector{Rule: "jwt-es256", PathPrefix: "app/api/test/"}, FalsePositive, "", "me"); err == nil {
		t.Fatal("false positive without a note accepted")
	}
	n, err := Decide(res, Selector{Rule: "jwt-es256", PathPrefix: "app/api/test/"}, FalsePositive, "assertion in a unit test", "Ada")
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}

	// The draft report works with open findings; the final one refuses.
	if _, err := Report(res, ReportOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := Report(res, ReportOptions{Now: now, Final: true, SignedOffBy: "Dr A"}); err == nil {
		t.Fatal("final report allowed with unreviewed findings")
	}

	// Rescan keeps the decision.
	res2, _ := Scan("Client", [][2]string{{"app", root}}, res, now)
	if f := byRuleFile(res2.Findings)["jwt-es256 api/test/auth.test.ts"]; f.Review.Decision != FalsePositive {
		t.Fatalf("review not carried over: %+v", f.Review)
	}

	// Confirm everything else, then the final report needs a signer.
	for i := range res2.Findings {
		if res2.Findings[i].Review.Decision == "" {
			res2.Findings[i].Review = Review{Decision: Confirmed, By: "Ada"}
		}
	}
	if _, err := Report(res2, ReportOptions{Now: now, Final: true}); err == nil {
		t.Fatal("final report allowed without a signer")
	}
	md, err := Report(res2, ReportOptions{Now: now, Final: true, SignedOffBy: "Dr A. Cryptographer"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Migration backlog", "Token signing (JWT/JOSE)", "signed off by **Dr A. Cryptographer**", "## Cryptography libraries", "Not covered by this audit"} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q", want)
		}
	}
	// No firm is named unless one is given; then it leads the final report.
	if strings.Contains(md, "Prepared by") || !strings.Contains(md, "Prepared for ") {
		t.Error("a final report without --prepared-by must not name who prepared it")
	}
	named, err := Report(res2, ReportOptions{Now: now, Final: true, SignedOffBy: "Dr A", PreparedBy: "Example Security Ltd"})
	if err != nil || !strings.Contains(named, "Prepared by Example Security Ltd for ") {
		t.Errorf("--prepared-by not on the final report: %v", err)
	}
	// A false positive is listed with its reason under "Ruled out on review",
	// and nowhere else.
	head, ruled, ok := strings.Cut(md, "## Ruled out on review")
	if !ok || strings.Contains(head, "auth.test.ts") {
		t.Error("false positive counted in the report body")
	}
	if !strings.Contains(ruled, "auth.test.ts") || !strings.Contains(ruled, "assertion in a unit test (Ada)") {
		t.Error("false positive and its reason missing from Ruled out on review")
	}
}

func TestTextMentionsDoNotCount(t *testing.T) {
	root := t.TempDir()
	// Page copy and comments naming algorithms, next to real use.
	write(t, root, "src/app/page.tsx", `export default function Page() {
  return (
    <div>
      <td>One TLS 1.3 handshake per hybrid group, offering only that group: X25519MLKEM768, SecP256r1MLKEM768</td>
      <p>RSA-3072 or P-384 is the recommended interim floor for every public certificate.</p>
      {/* ES256 tokens are out of scope here */}
    </div>
  );
}
const items = [{ body: "Whether the hosts agree to the hybrid post-quantum key exchange X25519MLKEM768 today." }];
`)
	write(t, root, "src/app/auth.ts", "const alg = \"ES256\";\n")
	write(t, root, "internal/tls.go", `package x
// Prefer P-256 here because the old clients need it.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
func name() string { return "P-256" } // the usual P-256 spelling
func msg() string { return "Certificate key is Ed25519; move to P-384 at next renewal." }
`)
	res, err := Scan("C", [][2]string{{"app", root}}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	text := map[string]bool{}
	for _, f := range res.Findings {
		text[fmt.Sprintf("%s:%d", f.File, f.Line)] = f.Text
	}
	for loc, want := range map[string]bool{
		"src/app/page.tsx:4": true, "src/app/page.tsx:5": true, "src/app/page.tsx:6": true,
		"src/app/page.tsx:10": true, "src/app/auth.ts:1": false,
		"internal/tls.go:2": true, "internal/tls.go:3": false, "internal/tls.go:4": false, "internal/tls.go:5": true,
	} {
		got, found := text[loc]
		if !found {
			t.Errorf("%s: no finding", loc)
		} else if got != want {
			t.Errorf("%s: text=%v, want %v", loc, got, want)
		}
	}

	// Page copy mentioning ML-KEM must not make the client look post-quantum ready.
	cb, _ := json.Marshal(CBOM(res))
	md, _ := Report(res, ReportOptions{Now: now})
	body, _, _ := strings.Cut(md, "## Named in text or comments")
	if strings.Count(body, "page.tsx") != 0 {
		t.Error("page copy counted in the report body")
	}
	if !strings.Contains(md, "## Named in text or comments (not counted)") {
		t.Error("text mentions not listed")
	}
	if strings.Contains(string(cb), "page.tsx") {
		t.Error("page copy in the CBOM")
	}
	if !strings.Contains(string(cb), `"qsaudit:status"`) || strings.Contains(string(cb), "cofield") {
		t.Error("CBOM properties must use the qsaudit: namespace")
	}
	if empty, _ := json.Marshal(CBOM(&Result{Client: "C"})); !strings.Contains(string(empty), `"components":[]`) {
		t.Error("an empty CBOM must have components: [] (not null)")
	}
	if !strings.Contains(string(cb), "internal/tls.go") {
		t.Error("real use missing from the CBOM")
	}

	// Bulk-deciding text mentions, then a confirmed one counts again.
	n, err := Decide(res, Selector{Text: true, OnlyOpen: true}, FalsePositive, "page copy and comments", "Ada")
	if err != nil || n != 6 {
		t.Fatalf("text bulk decision: n=%d err=%v", n, err)
	}
	for i := range res.Findings {
		if res.Findings[i].File == "internal/tls.go" && res.Findings[i].Line == 5 {
			res.Findings[i].Review = Review{Decision: Confirmed, By: "Ada"}
		}
	}
	cb, _ = json.Marshal(CBOM(res))
	if !strings.Contains(string(cb), `"line":5`) {
		t.Error("confirmed text finding not counted")
	}
}

func TestManualFindingsAndNotes(t *testing.T) {
	root, _ := fixtureRepo(t)
	res, _ := Scan("Client", [][2]string{{"app", root}}, nil, now)
	if _, _, err := Add(res, Manual{Where: "live: CDN", Area: "nope", Status: WeakClassical, Title: "x", By: "Ada"}); err == nil {
		t.Fatal("unknown area accepted")
	}
	m := Manual{Where: "live: Cloudflare zone example.com", Area: AreaTLS, Status: WeakClassical,
		Title: "Minimum TLS version is 1.0", Detail: "min_tls_version = 1.0", By: "Ada"}
	id, isNew, err := Add(res, m)
	if err != nil || !isNew {
		t.Fatalf("add: %v %v", isNew, err)
	}
	m.Detail = "min_tls_version = 1.0 (zone setting)"
	if id2, isNew, _ := Add(res, m); isNew || id2 != id {
		t.Fatal("same manual finding added twice")
	}
	if _, _, err := Add(res, Manual{Where: "live: KMS", Area: AreaKMS, Status: AtRisk, Title: "Signing key on P-256", Asset: "ECDSA-P256", By: "Ada"}); err != nil {
		t.Fatal(err)
	}

	// A rescan keeps findings added by hand.
	res2, _ := Scan("Client", [][2]string{{"app", root}}, res, now)
	manual := 0
	for _, f := range res2.Findings {
		if f.Rule == ManualRule {
			manual++
			if f.Review.Decision != Confirmed || f.Review.By != "Ada" {
				t.Errorf("manual finding lost its decision: %+v", f.Review)
			}
		}
	}
	if manual != 2 {
		t.Fatalf("manual findings after rescan = %d, want 2", manual)
	}
	cb, _ := json.Marshal(CBOM(res2))
	if !strings.Contains(string(cb), "live: KMS") {
		t.Error("manual finding with an asset missing from the CBOM")
	}

	// Notes survive regenerating the draft, and never reach the client version.
	notes := "## Engineer's notes\n\n- Keycloak realm signs with RS256 (needs-human: key size?)"
	old := "# Report\n\n## Sign-off\n\nCryptographer: ____\n\n" + notes + "\n"
	got := ExtractNotes(old)
	if got != notes {
		t.Fatalf("ExtractNotes = %q", got)
	}
	md, _ := Report(res2, ReportOptions{Now: now, Notes: got})
	if !strings.Contains(md, "Keycloak realm signs with RS256") || !strings.Contains(md, "*checked by hand:* live: Cloudflare zone example.com") {
		t.Error("draft missing notes or the manual finding")
	}
	if ExtractNotes(md) != notes {
		t.Error("notes not stable across a second regeneration")
	}
}

func TestCBOM(t *testing.T) {
	root, _ := fixtureRepo(t)
	res, _ := Scan("Client", [][2]string{{"app", root}}, nil, now)
	b, err := json.Marshal(CBOM(res))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties *struct {
				AssetType           string `json:"assetType"`
				AlgorithmProperties struct {
					Curve string `json:"curve"`
					Level *int   `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Evidence *struct {
				Occurrences []struct {
					Location string `json:"location"`
					Line     int    `json:"line"`
				} `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("header: %s %s", doc.BOMFormat, doc.SpecVersion)
	}
	found := map[string]bool{}
	for _, c := range doc.Components {
		found[c.Type+":"+c.Name] = true
		if c.Name == "ECDSA-P256" {
			if c.CryptoProperties.AlgorithmProperties.Curve != "secp256r1" || *c.CryptoProperties.AlgorithmProperties.Level != 0 || len(c.Evidence.Occurrences) < 3 {
				t.Errorf("ECDSA-P256 component: %+v", c)
			}
		}
	}
	for _, want := range []string{"cryptographic-asset:ECDSA-P256", "cryptographic-asset:RSA-2048", "cryptographic-asset:Ed25519", "library:jsonwebtoken"} {
		if !found[want] {
			t.Errorf("CBOM missing %s (have %v)", want, found)
		}
	}
}

func TestRuleEdgeCases(t *testing.T) {
	cases := []struct {
		line, kind, wantRule string
	}{
		{"tls.X25519MLKEM768,", "code", "pq-algorithm"},
		{"alg: 'ES256K'", "code", "jwt-es256k"},
		{"ssl_protocols TLSv1.2 TLSv1.3;", "config", ""}, // modern only: nothing
		{"KeyPairGenerator.getInstance(\"RSA\").initialize(2048)", "code", "rsa-2048"},
		{"ML-DSA-65 signature", "code", "pq-algorithm"},
		{"const sha = createHash('md5')", "code", "weak-hash-cipher"},
		{"curve = \"P-256\"", "iac", "kms-azure-ec256"},
		{"elliptic.P384()", "code", "ec-p384"},
		{"let parsa = 2048", "code", ""}, // "rsa" inside a word is not RSA
	}
	if got := redact(`ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`); strings.Contains(got, "redacted") {
		t.Errorf("policy name redacted: %s", got)
	}
	if got := redact(`key = "c2VjcmV0LWtleS1tYXRlcmlhbC0xMjM0NTY3ODkw"`); !strings.Contains(got, "redacted") {
		t.Errorf("base64 secret kept: %s", got)
	}
	for _, c := range cases {
		fs := matchLines("r", "f", c.kind, []byte(c.line), false)
		got := ""
		if len(fs) > 0 {
			got = fs[0].Rule
		}
		if got != c.wantRule {
			t.Errorf("%q: rule %q, want %q", c.line, got, c.wantRule)
		}
	}
}
