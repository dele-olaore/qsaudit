package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Load reads a findings file.
func Load(path string) (*Result, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Result
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

// Save writes a findings file atomically (write, then rename), so an
// interrupted review never leaves a half-written file.
func Save(path string, r *Result) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Selector picks findings to review: by IDs, or by rule (optionally only in
// files whose path contains a substring).
type Selector struct {
	IDs        []string
	Rule       string
	PathPrefix string
	Text       bool // only findings in comments or prose (see Finding.Text)
	OnlyOpen   bool // only findings with no decision yet
}

func (s Selector) match(f Finding) bool {
	if len(s.IDs) > 0 {
		for _, id := range s.IDs {
			if f.ID == id {
				return true
			}
		}
		return false
	}
	if s.Rule == "" && s.PathPrefix == "" && !s.Text {
		return false // refuse "everything": bulk decisions need a scope
	}
	if s.Text && !f.Text {
		return false
	}
	if s.Rule != "" && f.Rule != s.Rule {
		return false
	}
	if s.PathPrefix != "" && !strings.HasPrefix(f.Repo+"/"+f.File, s.PathPrefix) {
		return false
	}
	return !s.OnlyOpen || f.Review.Decision == ""
}

// Decide records a review decision on the selected findings and returns how
// many changed.
func Decide(r *Result, sel Selector, decision, note, by string) (int, error) {
	switch decision {
	case Confirmed, FalsePositive, NeedsHuman, "":
	default:
		return 0, fmt.Errorf("decision must be %s, %s or %s (or empty to clear)", Confirmed, FalsePositive, NeedsHuman)
	}
	if decision == FalsePositive && strings.TrimSpace(note) == "" {
		return 0, fmt.Errorf("a false-positive decision needs a note saying why (the cryptographer checks these)")
	}
	n := 0
	for i := range r.Findings {
		if sel.match(r.Findings[i]) {
			r.Findings[i].Review = Review{Decision: decision, Note: note, By: by}
			n++
		}
	}
	return n, nil
}

// Counted reports whether a finding counts in the report's summary, backlog
// and the CBOM: not a false positive, and, for a mention in text or a
// comment, only once a reviewer has confirmed it is real use.
func Counted(f Finding) bool {
	if f.Review.Decision == FalsePositive {
		return false
	}
	return !f.Text || f.Review.Decision == Confirmed
}

// ManualRule is the rule of findings added by hand (qsaudit add): what a
// reviewer found outside the scanned files, e.g. live CDN settings.
const ManualRule = "manual"

// Assets a manual finding can name, so it reaches the CBOM.
var NamedAssets = map[string]Asset{
	"ECDSA-P256": ecdsaP256, "EC-P256": ecP256, "Ed25519": edAsset, "X25519": x25519,
	"ECDSA-secp256k1": secp256k1, "EC-P384": ecP384, "RSA-2048": rsa2048, "RSA": rsaAny,
	"DH":           {Name: "DH", Primitive: "key-agree", QLevel: 0},
	"DSA":          {Name: "DSA", Primitive: "signature", QLevel: 0},
	"post-quantum": pqAny,
}

// Manual is a finding recorded by hand.
type Manual struct {
	Where    string // e.g. "live: Cloudflare zone example.com" or "api/deploy/lb.tf"
	Area     Area
	Status   Status
	Title    string
	Detail   string
	Advice   string
	Asset    string // a NamedAssets key, or empty
	Decision string // confirmed (default) or needs-human
	Note     string
	By       string
}

// Add records a manual finding, or updates it if the same one (same where,
// area and title) was added before. It returns the finding's ID and whether
// it was new.
func Add(r *Result, m Manual) (string, bool, error) {
	if strings.TrimSpace(m.Where) == "" || strings.TrimSpace(m.Title) == "" || strings.TrimSpace(m.By) == "" {
		return "", false, fmt.Errorf("--where, --title and --by are required")
	}
	areaOK := false
	for _, at := range AreaTitles {
		areaOK = areaOK || at.Area == m.Area
	}
	if !areaOK {
		return "", false, fmt.Errorf("unknown area %q", m.Area)
	}
	if _, ok := StatusOrder[m.Status]; !ok {
		return "", false, fmt.Errorf("unknown status %q", m.Status)
	}
	if m.Decision == "" {
		m.Decision = Confirmed
	}
	if m.Decision != Confirmed && m.Decision != NeedsHuman {
		return "", false, fmt.Errorf("a manual finding is %s or %s", Confirmed, NeedsHuman)
	}
	var asset Asset
	if m.Asset != "" {
		a, ok := NamedAssets[m.Asset]
		if !ok {
			return "", false, fmt.Errorf("unknown asset %q", m.Asset)
		}
		asset = a
	}
	f := Finding{
		Rule: ManualRule, Area: m.Area, Status: m.Status, Title: m.Title, File: m.Where, Detail: m.Detail,
		Advice: m.Advice, Asset: asset, Review: Review{Decision: m.Decision, Note: m.Note, By: m.By},
	}
	f.ID = findingID(Finding{Rule: ManualRule, Area: m.Area, File: m.Where, Snippet: m.Title})
	for i := range r.Findings {
		if r.Findings[i].ID == f.ID {
			r.Findings[i] = f
			return f.ID, false, nil
		}
	}
	r.Findings = append(r.Findings, f)
	return f.ID, true, nil
}
