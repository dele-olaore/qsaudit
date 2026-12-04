package audit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
)

// Key and certificate files are parsed, not pattern-matched, so we know the
// exact algorithm and size. Findings for them carry the type, size and (for
// certificates) subject and expiry, never any key material. A private key
// committed to a repository is also reported in its own right.

var keyExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true, ".key": true, ".pub": true}

func isKeyFileName(rel string) bool {
	base := filepath.Base(rel)
	if keyExts[strings.ToLower(filepath.Ext(base))] {
		return true
	}
	return strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ecdsa") ||
		strings.HasPrefix(base, "id_ed25519") || strings.HasPrefix(base, "id_dsa") || strings.HasPrefix(base, "ssh_host_")
}

// classify maps a parsed public key to an asset and status.
func classify(pub any) (Asset, Status, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return classifyRSA(k.N.BitLen())
	case *ecdsa.PublicKey:
		return classifyCurve(k.Curve.Params().Name)
	case ed25519.PublicKey:
		return edAsset, AtRisk, "Ed25519"
	}
	return Asset{Name: "Unknown key", QLevel: -1}, Inventory, fmt.Sprintf("%T", pub)
}

func classifyRSA(bits int) (Asset, Status, string) {
	a := Asset{Name: fmt.Sprintf("RSA-%d", bits), Primitive: "signature", Param: fmt.Sprint(bits), QLevel: 0}
	if bits < 3072 {
		return a, Upgrade, a.Name
	}
	return a, StopGap, a.Name
}

func classifyCurve(name string) (Asset, Status, string) {
	switch name {
	case "P-256":
		return ecdsaP256, AtRisk, "ECDSA P-256"
	case "P-384", "P-521":
		return Asset{Name: "ECDSA-" + strings.ReplaceAll(name, "-", ""), Primitive: "signature", Curve: name, QLevel: 0}, StopGap, "ECDSA " + name
	}
	return Asset{Name: "ECDSA-" + name, Primitive: "signature", Curve: name, QLevel: 0}, AtRisk, "ECDSA " + name
}

func keyFindings(repo, rel string, data []byte) []Finding {
	var out []Finding
	add := func(rule, title string, area Area, a Asset, st Status, detail, advice string) {
		f := Finding{Rule: rule, Area: area, Status: st, Title: title, Repo: repo, File: rel, Detail: detail, Asset: a, Advice: advice}
		f.ID = findingID(f)
		out = append(out, f)
	}
	certAdvice := "Reissue on RSA-3072 or P-384 at next renewal; ML-DSA certificates when your CA and clients support them."

	// PEM: possibly several blocks (a chain, or a key plus a certificate).
	rest := data
	sawPEM := false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		sawPEM = true
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				add("cert-unparsed", "Certificate (could not parse)", AreaKeys, Asset{QLevel: -1}, Inventory, err.Error(), "")
				continue
			}
			a, st, kd := classify(c.PublicKey)
			add("cert", "Certificate with "+kd+" key", AreaKeys, a, st,
				fmt.Sprintf("%s; subject %q; signed with %s; expires %s", kd, c.Subject.CommonName, c.SignatureAlgorithm, c.NotAfter.Format("2006-01-02")),
				certAdvice)
		case "PUBLIC KEY":
			if pub, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
				a, st, kd := classify(pub)
				add("public-key", "Public key: "+kd, AreaKeys, a, st, kd, adviceCurveOrRSA(st))
			}
		case "RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			kd, a, st := describePrivate(b)
			add("private-key", "Private key in the repository ("+kd+")", AreaKeys, a, st, kd,
				"A private key in source control should be treated as exposed: rotate it, remove it from history, and load keys from a secrets manager or KMS. "+adviceCurveOrRSA(st))
		}
	}
	if sawPEM {
		return out
	}

	// OpenSSH public keys: "ssh-ed25519 AAAA… comment", one per line.
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") && !strings.HasPrefix(fields[0], "sk-") {
			continue
		}
		a, st, kd := classifySSH(fields[0], fields[1])
		add("ssh-public-key", "SSH public key: "+kd, AreaSSH, a, st, kd, adviceSSH)
	}
	if len(out) > 0 {
		return out
	}

	// Binary DER certificate.
	if c, err := x509.ParseCertificate(data); err == nil {
		a, st, kd := classify(c.PublicKey)
		add("cert", "Certificate with "+kd+" key", AreaKeys, a, st,
			fmt.Sprintf("%s; subject %q; signed with %s; expires %s", kd, c.Subject.CommonName, c.SignatureAlgorithm, c.NotAfter.Format("2006-01-02")),
			certAdvice)
	}
	return out
}

func adviceCurveOrRSA(st Status) string {
	switch st {
	case AtRisk:
		return adviceCurve
	case Upgrade:
		return adviceRSA2048
	}
	return ""
}

// describePrivate names a private key's type and size without keeping it.
func describePrivate(b *pem.Block) (string, Asset, Status) {
	unknown := Asset{Name: "Private key", QLevel: -1}
	switch b.Type {
	case "ENCRYPTED PRIVATE KEY":
		return "encrypted, type unknown", unknown, Inventory
	case "DSA PRIVATE KEY":
		return "DSA", Asset{Name: "DSA", Primitive: "signature", QLevel: 0}, AtRisk
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			a, st, kd := classifyRSA(k.N.BitLen())
			return kd, a, st
		}
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			a, st, kd := classifyCurve(k.Curve.Params().Name)
			return kd, a, st
		}
	case "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			switch k := k.(type) {
			case *rsa.PrivateKey:
				a, st, kd := classifyRSA(k.N.BitLen())
				return kd, a, st
			case *ecdsa.PrivateKey:
				a, st, kd := classifyCurve(k.Curve.Params().Name)
				return kd, a, st
			case ed25519.PrivateKey:
				return "Ed25519", edAsset, AtRisk
			}
		}
	case "OPENSSH PRIVATE KEY":
		// Format: "openssh-key-v1\0", cipher, kdf, kdf options, key count,
		// then the public key blob, which starts with the key type. The
		// public part is not encrypted, so this works for protected keys too.
		const magic = "openssh-key-v1\x00"
		d := b.Bytes
		if bytes.HasPrefix(d, []byte(magic)) {
			d = d[len(magic):]
			var fields [][]byte
			for i := 0; i < 3 && d != nil; i++ {
				var f []byte
				f, d = sshString(d)
				fields = append(fields, f)
			}
			if len(d) >= 4 {
				d = d[4:] // number of keys
				if blob, _ := sshString(d); blob != nil {
					a, st, kd := classifySSHBlob(blob)
					return kd, a, st
				}
			}
		}
	}
	return "type unknown", unknown, Inventory
}

func classifySSH(kind, b64 string) (Asset, Status, string) {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return classifySSHType(kind, 0)
	}
	return classifySSHBlob(blob)
}

// classifySSHBlob reads an SSH wire-format public key: string type, then
// type-specific fields (for RSA: mpint e, mpint n).
func classifySSHBlob(blob []byte) (Asset, Status, string) {
	t, rest := sshString(blob)
	bits := 0
	if string(t) == "ssh-rsa" {
		_, rest = sshString(rest) // e
		if n, _ := sshString(rest); n != nil {
			bits = new(big.Int).SetBytes(n).BitLen()
		}
	}
	return classifySSHType(string(t), bits)
}

func classifySSHType(t string, rsaBits int) (Asset, Status, string) {
	switch {
	case t == "ssh-rsa":
		if rsaBits == 0 {
			return rsaAny, Upgrade, "ssh-rsa (size unknown)"
		}
		a, st, kd := classifyRSA(rsaBits)
		return a, st, "ssh-rsa " + kd
	case strings.Contains(t, "mldsa"):
		return Asset{Name: "ML-DSA (SSH)", Primitive: "signature", QLevel: 2}, PQReady, t
	case strings.Contains(t, "nistp384"), strings.Contains(t, "nistp521"):
		return ecP384, StopGap, t
	case t == "ssh-dss":
		return Asset{Name: "DSA", Primitive: "signature", QLevel: 0}, AtRisk, t
	case strings.Contains(t, "ed25519"):
		return edAsset, AtRisk, t
	case strings.Contains(t, "nistp256"):
		return ecdsaP256, AtRisk, t
	}
	return Asset{Name: t, QLevel: -1}, Inventory, t
}

// sshString reads one length-prefixed SSH string; nil if malformed.
func sshString(d []byte) ([]byte, []byte) {
	if len(d) < 4 {
		return nil, nil
	}
	n := binary.BigEndian.Uint32(d)
	if uint64(len(d)-4) < uint64(n) {
		return nil, nil
	}
	return d[4 : 4+n], d[4+n:]
}
