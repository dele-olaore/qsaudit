// Command qsaudit finds the cryptography in a set of repositories, records a
// review decision for each finding, and drafts a quantum-readiness report and
// a CycloneDX 1.6 CBOM.
//
//	qsaudit scan    --client "Acme Pay" --repo api=../api --repo app=../mobile --out audit/acme
//	qsaudit pending --findings audit/acme/findings.json [--rule jwt-es256]
//	qsaudit review  --findings audit/acme/findings.json --id 3fa9c1d2e4b5 --decision confirmed --note "..." --by "Ada"
//	qsaudit add     --findings audit/acme/findings.json --where "live: Cloudflare zone acme.com" --area tls --status weak-classical --title "Minimum TLS version 1.0" --by "Ada"
//	qsaudit report  --findings audit/acme/findings.json --out audit/acme/report.md [--final --signed-off-by "Dr X"]
//
// scan writes findings.json (for review) and cbom.json (CycloneDX 1.6). A
// rescan into the same folder keeps earlier review decisions for findings
// that are still there, and every finding added by hand. review and add
// rewrite cbom.json next to the findings file, so the two always agree.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dele-olaore/qsaudit/internal/audit"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{"scan": scan, "pending": pending, "review": review, "add": add, "report": report,
		"version": func([]string) error { fmt.Println(version()); return nil }}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		usage()
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "qsaudit:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  qsaudit scan    --client NAME --repo NAME=PATH [--repo …] --out DIR
  qsaudit pending --findings FILE [--rule ID] [--status at-risk] [--limit 50]
  qsaudit review  --findings FILE (--id ID[,ID…] | --rule ID | --path PREFIX | --text) --decision confirmed|false-positive|needs-human --note TEXT --by NAME
  qsaudit add     --findings FILE --where PLACE --area AREA --status STATUS --title TEXT [--detail TEXT] [--advice TEXT] [--asset NAME] [--decision confirmed|needs-human] [--note TEXT] --by NAME
  qsaudit report  --findings FILE --out FILE.md [--final --signed-off-by NAME] [--prepared-by FIRM]
  qsaudit version`)
}

type repoFlags [][2]string

func (r *repoFlags) String() string { return fmt.Sprint(*r) }
func (r *repoFlags) Set(v string) error {
	name, path, ok := strings.Cut(v, "=")
	if !ok || name == "" || path == "" {
		return errors.New("use --repo NAME=PATH")
	}
	*r = append(*r, [2]string{name, path})
	return nil
}

func scan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	client := fs.String("client", "", "client name (appears in the report)")
	out := fs.String("out", "", "output folder for findings.json and cbom.json")
	var repos repoFlags
	fs.Var(&repos, "repo", "NAME=PATH of a repository to scan (repeatable)")
	_ = fs.Parse(args)
	if *client == "" || *out == "" || len(repos) == 0 {
		return errors.New("--client, --out and at least one --repo are required")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	findingsPath := filepath.Join(*out, "findings.json")
	var prev *audit.Result
	if _, err := os.Stat(findingsPath); err == nil {
		if prev, err = audit.Load(findingsPath); err != nil {
			return err
		}
	}
	res, err := audit.Scan(*client, repos, prev, time.Now())
	if err != nil {
		return err
	}
	if err := saveWithCBOM(findingsPath, res); err != nil {
		return err
	}
	counts := map[audit.Status]int{}
	kept, text, ruledOut := 0, 0, 0
	for _, f := range res.Findings {
		switch {
		case audit.Counted(f):
			counts[f.Status]++
		case f.Review.Decision == audit.FalsePositive:
			ruledOut++
		default:
			text++
		}
		if f.Review.Decision != "" {
			kept++
		}
	}
	fmt.Fprintf(os.Stderr, "%d findings: at-risk %d, upgrade %d, weak %d, stop-gap %d, pq-ready %d, inventory %d; %d only named in text or comments (they count once confirmed); %d ruled out as false positives\n",
		len(res.Findings), counts[audit.AtRisk], counts[audit.Upgrade], counts[audit.WeakClassical], counts[audit.StopGap], counts[audit.PQReady], counts[audit.Inventory], text, ruledOut)
	if prev != nil {
		fmt.Fprintf(os.Stderr, "rescan: %d review decisions carried over from the previous findings file\n", kept)
	}
	fmt.Fprintf(os.Stderr, "wrote %s and %s\n", findingsPath, filepath.Join(*out, "cbom.json"))
	return nil
}

// saveWithCBOM writes the findings file and regenerates cbom.json beside it,
// so a review decision is reflected in the CBOM straight away.
func saveWithCBOM(findingsPath string, r *audit.Result) error {
	if err := audit.Save(findingsPath, r); err != nil {
		return err
	}
	cb, err := json.MarshalIndent(audit.CBOM(r), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(filepath.Dir(findingsPath), "cbom.json"), append(cb, '\n'), 0o600)
}

func pending(args []string) error {
	fs := flag.NewFlagSet("pending", flag.ExitOnError)
	path := fs.String("findings", "", "findings.json")
	rule := fs.String("rule", "", "only this rule")
	status := fs.String("status", "", "only this status")
	limit := fs.Int("limit", 50, "max findings to print")
	_ = fs.Parse(args)
	r, err := audit.Load(*path)
	if err != nil {
		return err
	}
	byRule := map[string]int{}
	shown := 0
	for _, f := range r.Findings {
		if f.Review.Decision != "" || (*rule != "" && f.Rule != *rule) || (*status != "" && string(f.Status) != *status) {
			continue
		}
		byRule[f.Rule]++
		if shown < *limit {
			shown++
			loc := f.Repo + "/" + f.File
			if f.Line > 0 {
				loc += fmt.Sprintf(":%d", f.Line)
			}
			text := f.Snippet
			if text == "" {
				text = f.Detail
			}
			test := ""
			if f.Test {
				test = " [test]"
			}
			if f.Text {
				test += " [text]"
			}
			fmt.Printf("%s  %-10s %-20s %s%s\n    %s\n", f.ID, f.Status, f.Rule, loc, test, text)
		}
	}
	total := 0
	var parts []string
	for k, v := range byRule {
		total += v
		parts = append(parts, fmt.Sprintf("%s=%d", k, v))
	}
	fmt.Printf("\n%d open findings (showing %d): %s\n", total, shown, strings.Join(parts, " "))
	return nil
}

func review(args []string) error {
	fs := flag.NewFlagSet("review", flag.ExitOnError)
	path := fs.String("findings", "", "findings.json")
	ids := fs.String("id", "", "finding ID(s), comma-separated")
	rule := fs.String("rule", "", "every open finding of this rule")
	prefix := fs.String("path", "", "only findings whose repo/file starts with this")
	text := fs.Bool("text", false, "every open finding that is only named in a comment or text")
	decision := fs.String("decision", "", "confirmed, false-positive or needs-human")
	note := fs.String("note", "", "why (required for false-positive)")
	by := fs.String("by", "", "who decided")
	_ = fs.Parse(args)
	if *by == "" {
		return errors.New("--by is required: every decision records who made it")
	}
	r, err := audit.Load(*path)
	if err != nil {
		return err
	}
	sel := audit.Selector{Rule: *rule, PathPrefix: *prefix, Text: *text, OnlyOpen: *ids == ""}
	if *ids != "" {
		sel.IDs = strings.Split(*ids, ",")
	}
	n, err := audit.Decide(r, sel, *decision, *note, *by)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("no findings matched")
	}
	if err := saveWithCBOM(*path, r); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "marked %d findings %s; cbom.json updated\n", n, *decision)
	return nil
}

func add(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	path := fs.String("findings", "", "findings.json")
	var m audit.Manual
	fs.StringVar(&m.Where, "where", "", `where it was found, e.g. "live: Cloudflare zone acme.com" or "api/deploy/lb.tf"`)
	area := fs.String("area", "", "token-signing, tls, ssh, mobile, kms-hsm, keys-certs, app-crypto, libraries or hygiene")
	status := fs.String("status", "", "at-risk, upgrade, weak-classical, stop-gap, pq-ready or inventory")
	fs.StringVar(&m.Title, "title", "", "what was found, in a few words")
	fs.StringVar(&m.Detail, "detail", "", "specifics, e.g. the setting and its value")
	fs.StringVar(&m.Advice, "advice", "", "what to do about it")
	fs.StringVar(&m.Asset, "asset", "", "algorithm for the CBOM: ECDSA-P256, EC-P256, Ed25519, X25519, ECDSA-secp256k1, EC-P384, RSA-2048, RSA, DH, DSA or post-quantum")
	fs.StringVar(&m.Decision, "decision", "", "confirmed (default) or needs-human")
	fs.StringVar(&m.Note, "note", "", "how it was checked, or the open question")
	fs.StringVar(&m.By, "by", "", "who found it")
	_ = fs.Parse(args)
	m.Area, m.Status = audit.Area(*area), audit.Status(*status)
	r, err := audit.Load(*path)
	if err != nil {
		return err
	}
	id, isNew, err := audit.Add(r, m)
	if err != nil {
		return err
	}
	if err := saveWithCBOM(*path, r); err != nil {
		return err
	}
	verb := "added"
	if !isNew {
		verb = "updated"
	}
	fmt.Fprintf(os.Stderr, "%s finding %s; cbom.json updated\n", verb, id)
	return nil
}

func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	path := fs.String("findings", "", "findings.json")
	out := fs.String("out", "", "report file (Markdown)")
	final := fs.Bool("final", false, "client version: needs every finding reviewed and --signed-off-by")
	signer := fs.String("signed-off-by", "", "cryptographer who reviewed the report")
	preparedBy := fs.String("prepared-by", "", "firm or team that ran the audit, named on the final report (optional)")
	_ = fs.Parse(args)
	if *path == "" || *out == "" {
		return errors.New("--findings and --out are required")
	}
	r, err := audit.Load(*path)
	if err != nil {
		return err
	}
	// Regenerating a draft keeps the engineer's notes from the one it replaces.
	var notes string
	if old, err := os.ReadFile(*out); err == nil {
		notes = audit.ExtractNotes(string(old))
	}
	opts := audit.ReportOptions{Now: time.Now(), Final: *final, SignedOffBy: *signer, PreparedBy: *preparedBy}
	if !*final {
		opts.Notes = notes
	}
	md, err := audit.Report(r, opts)
	if err != nil {
		return err
	}
	if notes != "" {
		if *final {
			fmt.Fprintln(os.Stderr, "note: the engineer's notes in", *out, "are not part of the client version and were dropped; write the final report to its own file")
		} else {
			fmt.Fprintln(os.Stderr, "kept the engineer's notes from the previous draft")
		}
	}
	if err := os.WriteFile(*out, []byte(md), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	return nil
}

// version is the release-stamped version, or for `go install …@vX.Y.Z` builds
// (which carry no stamp) the module version Go recorded in the binary.
func version() string {
	if audit.Version != "qsaudit dev" {
		return audit.Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return "qsaudit " + bi.Main.Version
	}
	return audit.Version
}
