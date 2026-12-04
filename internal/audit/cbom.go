package audit

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CycloneDX 1.6 CBOM, the format clients' security tools and auditors can
// read. Only the fields we fill are modelled. Findings that don't count are
// left out (false positives, and mentions in text or comments until a reviewer
// confirms them); other unreviewed findings are included (the CBOM is an
// inventory, and the report says what was reviewed).

type cbom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     cbomMeta    `json:"metadata"`
	Components   []component `json:"components"`
}

type cbomMeta struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []component `json:"components"`
	} `json:"tools"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *evidence         `json:"evidence,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive                string `json:"primitive,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	Curve                    string `json:"curve,omitempty"`
	NistQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

// CBOM builds the CycloneDX document from a scan result.
func CBOM(r *Result) any {
	// Components is never null: an empty inventory is "[]" to CycloneDX tools.
	doc := cbom{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid(), Version: 1, Components: []component{}}
	doc.Metadata.Timestamp = r.ScannedAt.Format(time.RFC3339)
	doc.Metadata.Tools.Components = []component{{Type: "application", Name: "qsaudit", Version: strings.TrimPrefix(Version, "qsaudit ")}}
	doc.Metadata.Component = &component{Type: "application", Name: r.Client}
	for _, rp := range r.Repos {
		doc.Metadata.Properties = append(doc.Metadata.Properties, property{"qsaudit:repo", rp.Name + "@" + orDash(rp.Commit)})
	}

	algos := map[string]*component{}
	var libs []component
	for _, f := range r.Findings {
		if !Counted(f) {
			continue
		}
		if f.Rule == "library" {
			name, version, _ := strings.Cut(f.Detail, "@")
			libs = append(libs, component{
				Type: "library", BOMRef: "lib/" + f.Repo + "/" + name, Name: name, Version: version,
				Evidence:   &evidence{Occurrences: []occurrence{{Location: f.Repo + "/" + f.File}}},
				Properties: []property{{"qsaudit:status", string(f.Status)}},
			})
			continue
		}
		if f.Asset.Name == "" {
			continue // inventory-only finding (e.g. pinning); lives in the report
		}
		c := algos[f.Asset.Name]
		if c == nil {
			ap := &algorithmProperties{Primitive: f.Asset.Primitive, Curve: f.Asset.Curve, ParameterSetIdentifier: f.Asset.Param}
			if f.Asset.QLevel >= 0 {
				q := f.Asset.QLevel
				ap.NistQuantumSecurityLevel = &q
			}
			c = &component{
				Type: "cryptographic-asset", BOMRef: "crypto/algorithm/" + slug(f.Asset.Name), Name: f.Asset.Name,
				CryptoProperties: &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap},
				Evidence:         &evidence{},
				Properties:       []property{{"qsaudit:status", string(f.Status)}},
			}
			algos[f.Asset.Name] = c
		}
		ctx := f.Title
		if f.Detail != "" {
			ctx += ": " + f.Detail
		}
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, occurrence{Location: location(f), Line: f.Line, AdditionalContext: ctx})
	}

	names := make([]string, 0, len(algos))
	for n := range algos {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		doc.Components = append(doc.Components, *algos[n])
	}
	sort.Slice(libs, func(i, j int) bool { return libs[i].BOMRef < libs[j].BOMRef })
	doc.Components = append(doc.Components, libs...)
	return doc
}

func slug(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "-", "/", "-", "(", "", ")", "").Replace(s))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// location is repo/file for scanned findings, and the recorded place for
// findings added by hand.
func location(f Finding) string {
	if f.Repo == "" {
		return f.File
	}
	return f.Repo + "/" + f.File
}
