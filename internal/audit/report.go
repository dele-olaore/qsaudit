package audit

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// What a migration team does about each area. These become the migration
// backlog in the report, so the client gets a fixed list of work, not just findings.
var areaPlan = map[Area]string{
	AreaJWT:     "Move token signing to ES384 or RSA-3072 as a stop-gap and plan ML-DSA. Publish old and new keys in the JWKS during the change, then retire the old key.",
	AreaTLS:     "Enable hybrid X25519MLKEM768 key exchange on every TLS endpoint (load balancers, CDNs, servers, service mesh), and turn off TLS 1.0/1.1.",
	AreaSSH:     "Upgrade OpenSSH to 10.6+ (mlkem768x25519-sha256 key exchange), then rotate host and user keys to ssh-mldsa44-ed25519.",
	AreaMobile:  "Inventory device-binding and biometric keys; design re-binding so the algorithm can change without re-enrolling customers; plan pinned-key changes ahead of certificate rotation.",
	AreaKMS:     "Create new KMS keys on P-384/RSA-3072 (or ML-DSA where offered), plan rotation of 256-bit EC keys, and get HSM vendors' post-quantum firmware dates.",
	AreaKeys:    "Reissue certificates on RSA-3072/P-384 at next renewal. Remove committed private keys, rotate them, and load keys from a secrets manager or KMS.",
	AreaCode:    "Replace 256-bit curves and small RSA keys in application code; prefer ML-KEM/ML-DSA where libraries support it, P-384/RSA-3072 as a stop-gap.",
	AreaLibrary: "Upgrade cryptography libraries to versions with post-quantum support (e.g. Bouncy Castle jdk18on, recent OpenSSL/BoringSSL, Go 1.24+).",
	AreaHygiene: "Remove MD5/SHA-1/DES/RC4 where they protect anything, and disable TLS 1.0/1.1.",
}

// ReportOptions controls the report.
type ReportOptions struct {
	Now time.Time
	// Final produces the client version: it requires every finding to be
	// reviewed and a cryptographer's name for the sign-off.
	Final       bool
	SignedOffBy string
	// PreparedBy names the firm or team that ran the audit, on the final
	// report's first line. Empty leaves it out.
	PreparedBy string
	MaxRows    int // per area in the findings tables; default 40
	// Notes is the engineer's notes section (from "## Engineer's notes" on),
	// kept from the previous draft so regenerating it doesn't lose them.
	// Drafts only: the client version never carries them.
	Notes string
}

// NotesHeading starts the engineer's notes in a draft report.
const NotesHeading = "## Engineer's notes"

// ExtractNotes returns the engineer's notes section of an earlier draft
// (from its heading to the end, or to a later "## Sign-off"), or "".
func ExtractNotes(md string) string {
	i := strings.Index(md, "\n"+NotesHeading)
	if i < 0 {
		if !strings.HasPrefix(md, NotesHeading) {
			return ""
		}
	} else {
		md = md[i+1:]
	}
	if j := strings.Index(md, "\n## Sign-off"); j >= 0 {
		md = md[:j]
	}
	return strings.TrimSpace(md)
}

// Report renders the audit report as Markdown.
func Report(r *Result, o ReportOptions) (string, error) {
	if o.MaxRows <= 0 {
		o.MaxRows = 40
	}
	unreviewed, needsHuman, falsePos := 0, 0, 0
	for _, f := range r.Findings {
		switch f.Review.Decision {
		case "":
			unreviewed++
		case NeedsHuman:
			needsHuman++
		case FalsePositive:
			falsePos++
		}
	}
	if o.Final {
		switch {
		case unreviewed > 0:
			return "", fmt.Errorf("%d findings are not reviewed yet; a final report needs every finding reviewed", unreviewed)
		case needsHuman > 0:
			return "", fmt.Errorf("%d findings are still marked needs-human; resolve them first", needsHuman)
		case strings.TrimSpace(o.SignedOffBy) == "":
			return "", errors.New("a final report needs --signed-off-by (the cryptographer who reviewed it)")
		}
	}

	// Findings that count (see Counted), the text mentions still waiting for
	// a decision, and what reviewers ruled out.
	var fs, textOnly, ruledOut []Finding
	manual := 0
	for _, f := range r.Findings {
		switch {
		case Counted(f):
			fs = append(fs, f)
		case f.Review.Decision == FalsePositive:
			ruledOut = append(ruledOut, f)
		default:
			textOnly = append(textOnly, f)
		}
		if f.Rule == ManualRule {
			manual++
		}
	}

	var b strings.Builder
	title := "Cryptographic Exposure Audit: " + r.Client
	fmt.Fprintf(&b, "# %s\n\n", title)
	if o.Final {
		by := ""
		if p := strings.TrimSpace(o.PreparedBy); p != "" {
			by = " by " + p
		}
		fmt.Fprintf(&b, "**Confidential.** Prepared%s for %s, %s. Reviewed and signed off by %s.\n\n", by, r.Client, o.Now.Format("2 January 2006"), o.SignedOffBy)
	} else {
		fmt.Fprintf(&b, "**DRAFT for review, not for the client.** Generated %s. %d findings not yet reviewed, %d need a human decision, %d marked false positive, %d named only in text or comments and not counted.\n\n",
			o.Now.Format("2 Jan 2006 15:04 MST"), unreviewed, needsHuman, falsePos, len(textOnly))
	}

	b.WriteString("## Summary\n\n")
	counts := map[Area]map[Status]int{}
	for _, f := range fs {
		if counts[f.Area] == nil {
			counts[f.Area] = map[Status]int{}
		}
		counts[f.Area][f.Status]++
	}
	statuses := []Status{AtRisk, Upgrade, WeakClassical, StopGap, PQReady, Inventory}
	b.WriteString("| Area | At risk | Upgrade | Weak (classical) | Stop-gap | PQ-ready | Inventory |\n|---|---|---|---|---|---|---|\n")
	for _, at := range AreaTitles {
		c := counts[at.Area]
		if c == nil {
			continue
		}
		fmt.Fprintf(&b, "| %s |", at.Title)
		for _, s := range statuses {
			fmt.Fprintf(&b, " %s |", countCell(c[s]))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n*At risk* = 256-bit elliptic curves, EdDSA, DSA or old Diffie-Hellman, which the NSA's 1 December 2026 advisory asks owners to inventory and move away from. *Upgrade* = RSA-2048 or RSA of unknown size. *Stop-gap* = P-384/P-521/RSA-3072+: fine for now, still classical. Counts include test code, which is lower priority, and leave out algorithms that are only named in comments or text (page copy, messages) unless a reviewer confirmed them.\n\n")

	b.WriteString("## Migration backlog\n\nIn suggested order. Each item is a piece of work a squad can pick up.\n\n")
	n := 0
	for _, at := range AreaTitles {
		c := counts[at.Area]
		urgent := c[AtRisk] + c[Upgrade] + c[WeakClassical]
		if urgent == 0 {
			continue
		}
		n++
		fmt.Fprintf(&b, "%d. **%s** (%d findings). %s\n", n, at.Title, urgent, areaPlan[at.Area])
	}
	if n == 0 {
		b.WriteString("No at-risk, upgrade or weak findings.\n")
	}
	b.WriteString("\n")

	b.WriteString("## Findings by area\n\n")
	for _, at := range AreaTitles {
		var rows []Finding
		for _, f := range fs {
			if f.Area == at.Area && f.Area != AreaLibrary {
				rows = append(rows, f)
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s\n\n| Status | Finding | Where | Review |\n|---|---|---|---|\n", at.Title)
		for i, f := range rows {
			if i == o.MaxRows {
				fmt.Fprintf(&b, "| | *…and %d more in the findings file* | | |\n", len(rows)-o.MaxRows)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Status, cell(what(f)), cell(where(f)), cell(reviewCell(f.Review)))
		}
		b.WriteString("\n")
	}

	if len(textOnly) > 0 {
		b.WriteString("## Named in text or comments (not counted)\n\nThese lines name an algorithm in a comment, a message or page copy rather than using it. They count only if a reviewer confirms them.\n\n| Finding | Where | Review |\n|---|---|---|\n")
		writeRows(&b, textOnly, o.MaxRows, func(f Finding) string {
			return fmt.Sprintf("| %s | %s | %s |\n", cell(what(f)), cell(where(f)), cell(reviewCell(f.Review)))
		})
		b.WriteString("\n")
	}

	var libs []Finding
	for _, f := range fs {
		if f.Area == AreaLibrary {
			libs = append(libs, f)
		}
	}
	if len(libs) > 0 {
		b.WriteString("## Cryptography libraries\n\n| Library | Where | What to check |\n|---|---|---|\n")
		for _, f := range libs {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(f.Detail), cell(f.Repo+"/"+f.File), cell(f.Advice))
		}
		b.WriteString("\n")
	}

	if len(ruledOut) > 0 {
		b.WriteString("## Ruled out on review\n\nMatches a reviewer checked in context and found not to be cryptographic use, with the reason.\n\n| Finding | Where | Why |\n|---|---|---|\n")
		writeRows(&b, ruledOut, o.MaxRows*5, func(f Finding) string {
			why := f.Review.Note
			if f.Review.By != "" {
				why += " (" + f.Review.By + ")"
			}
			return fmt.Sprintf("| %s | %s | %s |\n", cell(what(f)), cell(where(f)), cell(why))
		})
		b.WriteString("\n")
	}

	b.WriteString("## Scope\n\n| Repository | Commit | Files scanned |\n|---|---|---|\n")
	for _, rp := range r.Repos {
		fmt.Fprintf(&b, "| %s | %s | %d |\n", rp.Name, orDash(rp.Commit), rp.Files)
	}
	if manual > 0 {
		fmt.Fprintf(&b, "\nAlso checked by hand, outside the scanned files: %d item(s), marked *checked by hand* in the tables.\n", manual)
	}
	b.WriteString("\n**Not covered by this audit:** running systems and their live configuration (load balancers, CDNs, HSM settings) unless they are defined in the repositories or listed as checked by hand; vendor products and binaries (core systems, payment switches, mobile SDKs); compiled mobile apps; databases and stored data. A vendor questionnaire covers the vendor side.\n\n")
	b.WriteString("**Method:** automated scan of source, configuration, infrastructure code, key and certificate files and dependency manifests (" + r.Tool + "), each finding reviewed in context by an engineer, and the whole report reviewed by a cryptographer.\n\n")

	b.WriteString("## Sign-off\n\n")
	if o.Final {
		fmt.Fprintf(&b, "Reviewed and signed off by **%s**, %s.\n", o.SignedOffBy, o.Now.Format("2 January 2006"))
	} else {
		b.WriteString("Cryptographer: ________________________  Date: ____________\n\n*To produce the client version: every finding reviewed, then `qsaudit report --final --signed-off-by \"Name\"`.*\n")
		if notes := strings.TrimSpace(o.Notes); notes != "" {
			b.WriteString("\n" + notes + "\n")
		}
	}
	return b.String(), nil
}

func what(f Finding) string {
	s := f.Title
	if f.Detail != "" {
		s += ": " + f.Detail
	} else if f.Snippet != "" {
		s += ": `" + strings.ReplaceAll(f.Snippet, "`", "'") + "`"
	}
	if f.Test {
		s += " *(test code)*"
	}
	return s
}

func writeRows(b *strings.Builder, rows []Finding, max int, row func(Finding) string) {
	for i, f := range rows {
		if i == max {
			fmt.Fprintf(b, "| *…and %d more in the findings file* | | |\n", len(rows)-max)
			return
		}
		b.WriteString(row(f))
	}
}

func where(f Finding) string {
	if f.Rule == ManualRule {
		return "*checked by hand:* " + f.File
	}
	s := f.Repo + "/" + f.File
	if f.Line > 0 {
		s += fmt.Sprintf(":%d", f.Line)
	}
	return "`" + s + "`"
}

func reviewCell(r Review) string {
	if r.Decision == "" {
		return "—"
	}
	if r.Note != "" {
		return r.Decision + ": " + r.Note
	}
	return r.Decision
}

func countCell(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

// cell keeps Markdown table cells on one line and pipe-safe.
func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}
