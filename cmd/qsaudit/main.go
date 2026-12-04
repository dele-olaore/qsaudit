// Command qsaudit finds the cryptography in a set of repositories, records a
// review decision for each finding, and drafts a quantum-readiness report and
// a CycloneDX 1.6 CBOM.
//
//	qsaudit scan    --client "Acme Pay" --repo api=../api --repo app=../mobile --out audit/acme
//	qsaudit pending --findings audit/acme/findings.json [--rule jwt-es256]
//	qsaudit review  --findings audit/acme/findings.json --id 3fa9c1d2e4b5 --decision confirmed --note "..." --by "Ada"
//	qsaudit report  --findings audit/acme/findings.json --out audit/acme/report.md [--final --signed-off-by "Dr X"]
//
// scan writes findings.json (for review) and cbom.json (CycloneDX 1.6). A
// rescan into the same folder keeps earlier review decisions for findings
// that are still there.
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
	cmds := map[string]func([]string) error{"scan": scan, "pending": pending, "review": review, "report": report,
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
  qsaudit review  --findings FILE (--id ID[,ID…] | --rule ID [--path PREFIX] | --path PREFIX) --decision confirmed|false-positive|needs-human --note TEXT --by NAME
  qsaudit report  --findings FILE --out FILE.md [--final --signed-off-by NAME]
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
	if err := audit.Save(findingsPath, res); err != nil {
		return err
	}
	cb, _ := json.MarshalIndent(audit.CBOM(res), "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "cbom.json"), append(cb, '\n'), 0o600); err != nil {
		return err
	}
	counts := map[audit.Status]int{}
	kept := 0
	for _, f := range res.Findings {
		counts[f.Status]++
		if f.Review.Decision != "" {
			kept++
		}
	}
	fmt.Fprintf(os.Stderr, "%d findings (at-risk %d, upgrade %d, weak %d, stop-gap %d, pq-ready %d, inventory %d); %d earlier review decisions kept\nwrote %s and %s\n",
		len(res.Findings), counts[audit.AtRisk], counts[audit.Upgrade], counts[audit.WeakClassical], counts[audit.StopGap], counts[audit.PQReady], counts[audit.Inventory],
		kept, findingsPath, filepath.Join(*out, "cbom.json"))
	return nil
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
	sel := audit.Selector{Rule: *rule, PathPrefix: *prefix, OnlyOpen: *ids == ""}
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
	if err := audit.Save(*path, r); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "marked %d findings %s\n", n, *decision)
	return nil
}

func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	path := fs.String("findings", "", "findings.json")
	out := fs.String("out", "", "report file (Markdown)")
	final := fs.Bool("final", false, "client version: needs every finding reviewed and --signed-off-by")
	signer := fs.String("signed-off-by", "", "cryptographer who reviewed the report")
	_ = fs.Parse(args)
	if *path == "" || *out == "" {
		return errors.New("--findings and --out are required")
	}
	r, err := audit.Load(*path)
	if err != nil {
		return err
	}
	md, err := audit.Report(r, audit.ReportOptions{Now: time.Now(), Final: *final, SignedOffBy: *signer})
	if err != nil {
		return err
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
