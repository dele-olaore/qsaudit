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
	if s.Rule == "" && s.PathPrefix == "" {
		return false // refuse "everything": bulk decisions need a scope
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
