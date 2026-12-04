package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Finding is one piece of evidence: a rule that matched a line, a parsed key
// or certificate file, or a crypto library in a manifest.
type Finding struct {
	ID      string `json:"id"` // stable across rescans: rule + file + normalised line text
	Rule    string `json:"rule"`
	Area    Area   `json:"area"`
	Status  Status `json:"status"`
	Title   string `json:"title"`
	Repo    string `json:"repo"`
	File    string `json:"file"` // relative to the repo root
	Line    int    `json:"line,omitempty"`
	Snippet string `json:"snippet,omitempty"` // trimmed and redacted; never key material
	Detail  string `json:"detail,omitempty"`  // e.g. "RSA-2048, expires 2027-03-01"
	Test    bool   `json:"test,omitempty"`    // in test/fixture code: lower priority
	// Text: the match is in a comment, a sentence in a string, or page copy
	// (JSX text), so it names an algorithm rather than using one. Text
	// findings still need a decision but only count once confirmed, so web
	// copy that mentions ML-KEM can't make a client look post-quantum ready.
	Text   bool   `json:"text,omitempty"`
	Asset  Asset  `json:"asset"`
	Advice string `json:"advice,omitempty"`
	Review Review `json:"review"`
}

// Review is filled in by the reviewing engineer, then checked by the
// cryptographer. Decision is one of confirmed, false-positive, needs-human
// (empty = not reviewed yet).
type Review struct {
	Decision string `json:"decision"`
	Note     string `json:"note,omitempty"`
	By       string `json:"by,omitempty"`
}

// Review decisions.
const (
	Confirmed     = "confirmed"
	FalsePositive = "false-positive"
	NeedsHuman    = "needs-human"
)

// RepoInfo records what was scanned, for the report's scope section.
type RepoInfo struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Commit string `json:"commit,omitempty"`
	Files  int    `json:"files_scanned"`
}

// Result is the whole output of a scan (the findings file).
type Result struct {
	Client    string     `json:"client"`
	ScannedAt time.Time  `json:"scanned_at"`
	Tool      string     `json:"tool"`
	Repos     []RepoInfo `json:"repos"`
	Findings  []Finding  `json:"findings"`
}

// Version of the rules and tool, recorded in every output.
var Version = "qsaudit dev" // set by release builds: -ldflags "-X …/internal/audit.Version=qsaudit vX.Y.Z"

// Directories never worth scanning: dependencies, build output, VCS data.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "target": true,
	".gradle": true, ".idea": true, ".next": true, "out": true, "coverage": true, "Pods": true,
	"__pycache__": true, ".venv": true, "venv": true, ".terraform": true, "bower_components": true,
	".dart_tool": true, "DerivedData": true,
}

// Lock files repeat every dependency's hash (lots of "sha1-…") and add
// nothing the manifests don't already say.
var skipFiles = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "go.sum": true, "composer.lock": true,
	"Podfile.lock": true, "Gemfile.lock": true, "Cargo.lock": true, "poetry.lock": true, "pubspec.lock": true,
	"gradle.lockfile": true, "Pipfile.lock": true,
}

var kinds = map[string]string{
	".go": "code", ".java": "code", ".kt": "code", ".kts": "code", ".scala": "code", ".groovy": "code",
	".js": "code", ".jsx": "code", ".ts": "code", ".tsx": "code", ".mjs": "code", ".cjs": "code",
	".py": "code", ".rb": "code", ".php": "code", ".cs": "code", ".swift": "code", ".m": "code", ".mm": "code",
	".dart": "code", ".rs": "code", ".c": "code", ".cc": "code", ".cpp": "code", ".h": "code", ".hpp": "code",
	".sh": "code", ".bash": "code", ".ps1": "code",
	".yaml": "config", ".yml": "config", ".json": "config", ".toml": "config", ".ini": "config", ".conf": "config",
	".cnf": "config", ".cfg": "config", ".properties": "config", ".env": "config", ".xml": "config", ".plist": "config",
	".gradle": "config", ".tf": "iac", ".tfvars": "iac", ".hcl": "iac", ".bicep": "iac",
}

var namedKinds = map[string]string{
	"sshd_config": "sshd_config", "ssh_config": "ssh_config", "Dockerfile": "code", "Makefile": "code",
	"nginx.conf": "config", "openssl.cnf": "config", "authorized_keys": "config", "known_hosts": "config",
	"Jenkinsfile": "code", ".env": "config",
}

func fileKind(path string) string {
	base := filepath.Base(path)
	if k, ok := namedKinds[base]; ok {
		return k
	}
	if strings.HasPrefix(base, ".env") {
		return "config"
	}
	return kinds[strings.ToLower(filepath.Ext(base))]
}

func ruleApplies(r *Rule, kind string) bool {
	if len(r.Files) == 0 {
		return true
	}
	for _, f := range r.Files {
		if f == kind || (f == "config" && (kind == "sshd_config" || kind == "ssh_config")) {
			return true
		}
	}
	return false
}

var testPath = regexp.MustCompile(`(?i)(^|/)(test|tests|spec|specs|__tests__|testdata|fixtures?|mocks?|examples?|samples?)(/|$)|[._-](test|spec)\.[a-z]+$|_test\.go$`)

const maxFileSize = 2 << 20 // 2 MB: bigger text files are generated or data

// ScanRepo walks one repository and returns its findings.
func ScanRepo(name, root string) (RepoInfo, []Finding, error) {
	info := RepoInfo{Name: name, Path: root, Commit: gitCommit(root)}
	inRepo := gitFiles(root) // nil when root is not a git work tree
	var out []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || skipFiles[d.Name()] {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if inRepo != nil && !inRepo[rel] {
			return nil // git-ignored: not part of the repository
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > maxFileSize {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || isBinary(data) {
			// DER certificates are binary; try them as key material only.
			if err == nil && isKeyFileName(rel) {
				out = append(out, keyFindings(name, rel, data)...)
			}
			return nil
		}
		info.Files++
		test := testPath.MatchString(rel)

		if isKeyFileName(rel) || bytes.Contains(data, []byte("-----BEGIN ")) {
			kf := keyFindings(name, rel, data)
			for i := range kf {
				kf[i].Test = test
			}
			out = append(out, kf...)
		}
		if isManifest(rel) {
			out = append(out, libraryFindings(name, rel, data)...)
		}
		if kind := fileKind(rel); kind != "" {
			out = append(out, matchLines(name, rel, kind, data, test)...)
		}
		return nil
	})
	return info, out, err
}

func matchLines(repo, rel, kind string, data []byte, test bool) []Finding {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	var out []Finding
	inPEM := false
	for i, line := range lines {
		// Never look inside PEM blocks: they are handled (without copying
		// any content) by keyFindings.
		if strings.Contains(line, "-----BEGIN ") {
			inPEM = true
		}
		if inPEM {
			if strings.Contains(line, "-----END ") {
				inPEM = false
			}
			continue
		}
		if len(line) > 2000 { // minified code; patterns would be noise
			continue
		}
		for ri := range Rules {
			r := &Rules[ri]
			if !ruleApplies(r, kind) || !r.Re.MatchString(line) {
				continue
			}
			f := Finding{
				Rule: r.ID, Area: r.Area, Status: r.Status, Title: r.Title, Repo: repo, File: rel, Line: i + 1,
				Snippet: redact(line), Test: test, Asset: r.Asset, Advice: r.Advice,
				Text: isText(line, r.Re.FindStringIndex(line)[0]),
			}
			if r.PQ != nil {
				end := min(i+r.Window, len(lines)-1)
				if r.PQ.MatchString(strings.Join(lines[i:end+1], "\n")) {
					f.Status, f.Title = PQReady, r.PQTitle
				}
			}
			f.ID = findingID(f)
			out = append(out, f)
			break // first (most specific) rule wins for this line
		}
	}
	return out
}

func findingID(f Finding) string {
	if f.Rule == ManualRule {
		h := sha256.Sum256([]byte(f.Rule + "\x00" + string(f.Area) + "\x00" + f.File + "\x00" + f.Snippet))
		return hex.EncodeToString(h[:6])
	}
	h := sha256.Sum256([]byte(f.Rule + "\x00" + f.Repo + "\x00" + f.File + "\x00" + strings.Join(strings.Fields(f.Snippet), " ") + "\x00" + f.Detail))
	return hex.EncodeToString(h[:6])
}

// Long base64/hex runs look like keys, tokens or hashes. They are cut from
// snippets so a findings file can never carry a secret out of a client repo.
var secretish = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)

func redact(line string) string {
	s := strings.TrimSpace(line)
	s = secretish.ReplaceAllStringFunc(s, func(m string) string {
		return redactRun(m)
	})
	if len(s) > 160 {
		s = s[:157] + "…"
	}
	return s
}

func isBinary(b []byte) bool {
	n := min(len(b), 8000)
	return bytes.IndexByte(b[:n], 0) >= 0
}

// gitFiles lists files git tracks plus untracked files that are not
// ignored, i.e. what a fresh clone plus uncommitted work would contain.
// Ignored files (local secrets, build output) are not the client's
// repository and must not be reported as if they were committed.
func gitFiles(root string) map[string]bool {
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, f := range strings.Split(string(out), "\x00") {
		if f != "" {
			m[f] = true
		}
	}
	return m
}

func gitCommit(root string) string {
	out, err := exec.Command("git", "-C", root, "rev-parse", "--short=12", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Scan runs ScanRepo over several repositories (name=path pairs) and merges
// review decisions from a previous findings file, matched by finding ID.
func Scan(client string, repos [][2]string, previous *Result, now time.Time) (*Result, error) {
	res := &Result{Client: client, ScannedAt: now.UTC(), Tool: Version}
	for _, r := range repos {
		info, fs, err := ScanRepo(r[0], r[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r[0], err)
		}
		res.Repos = append(res.Repos, info)
		res.Findings = append(res.Findings, fs...)
	}
	if previous != nil {
		old := map[string]Review{}
		for _, f := range previous.Findings {
			old[f.ID] = f.Review
		}
		for i := range res.Findings {
			res.Findings[i].Review = old[res.Findings[i].ID]
		}
		// Findings added by hand (qsaudit add) aren't in any file, so a
		// rescan can't find them again: carry them over as they are.
		for _, f := range previous.Findings {
			if f.Rule == ManualRule {
				res.Findings = append(res.Findings, f)
			}
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if StatusOrder[a.Status] != StatusOrder[b.Status] {
			return StatusOrder[a.Status] < StatusOrder[b.Status]
		}
		if a.Text != b.Text {
			return !a.Text
		}
		if a.Test != b.Test {
			return !a.Test
		}
		if a.Repo+a.File != b.Repo+b.File {
			return a.Repo+a.File < b.Repo+b.File
		}
		return a.Line < b.Line
	})
	return res, nil
}

// redactRun decides whether one long run of token characters looks like a
// secret. Identifiers are kept: letters only (camelCase names), or names
// made of short hyphen/underscore-separated parts (policy names, constants).
// Keys and tokens have long unbroken mixed runs.
func redactRun(m string) string {
	if !strings.ContainsAny(m, "0123456789+/=") {
		return m
	}
	if !strings.ContainsAny(m, "+/=") && strings.ContainsAny(m, "-_") {
		short := true
		for _, part := range strings.FieldsFunc(m, func(r rune) bool { return r == '-' || r == '_' }) {
			if len(part) > 20 {
				short = false
				break
			}
		}
		if short {
			return m
		}
	}
	return "[redacted]"
}
