package audit

import (
	"regexp"
	"strings"
)

// isText reports whether the match at byte offset at in line is in prose
// rather than code or configuration: a comment, a sentence inside a string
// literal, or markup text such as a JSX paragraph. It is a heuristic that
// errs towards "code": a text finding is still listed for review, it just
// isn't counted until a reviewer confirms it.
func isText(line string, at int) bool {
	trimmed := strings.TrimSpace(line)
	if isCommentLine(trimmed) {
		return true
	}
	if c := trailingComment(line); c >= 0 && at > c {
		return true
	}
	if s, e, ok := enclosingString(line, at); ok {
		return proseWords(line[s:e]) >= 5
	}
	// Markup text (JSX/HTML children): drop the tags, then it must read as a
	// sentence and carry none of the punctuation code statements need.
	plain := tagRe.ReplaceAllString(trimmed, " ")
	if strings.ContainsAny(plain, "{};=") {
		return false
	}
	// Between tags (a table cell, a list item) a short phrase is enough;
	// bare lines need a whole sentence.
	if plain != trimmed {
		return proseWords(plain) >= 5
	}
	return proseWords(plain) >= 8
}

var tagRe = regexp.MustCompile(`<[^<>]*>`)

// C preprocessor lines start with # but are code.
var preprocessor = regexp.MustCompile(`^#\s*(include|define|undef|if|ifdef|ifndef|elif|else|endif|pragma|import|error|line)\b`)

func isCommentLine(t string) bool {
	switch {
	case strings.HasPrefix(t, "//"), strings.HasPrefix(t, "/*"), strings.HasPrefix(t, "<!--"),
		strings.HasPrefix(t, "-- "), t == "*", strings.HasPrefix(t, "* "), strings.HasPrefix(t, "*/"),
		strings.HasPrefix(t, "{/*"):
		return true
	case strings.HasPrefix(t, "#"):
		return !strings.HasPrefix(t, "#!") && !preprocessor.MatchString(t)
	}
	return false
}

// trailingComment returns where a // comment starts after code on the line,
// or -1. "//" inside a string (URLs) doesn't count.
func trailingComment(line string) int {
	inStr := byte(0)
	for i := 0; i < len(line)-1; i++ {
		ch := line[i]
		switch {
		case inStr != 0:
			if ch == '\\' {
				i++
			} else if ch == inStr {
				inStr = 0
			}
		case ch == '"' || ch == '\'' || ch == '`':
			inStr = ch
		case ch == '/' && line[i+1] == '/' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return i
		}
	}
	return -1
}

// enclosingString finds the quoted string literal containing offset at, if
// any, and returns the bounds of its content.
func enclosingString(line string, at int) (start, end int, ok bool) {
	inStr, from := byte(0), 0
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inStr != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == inStr {
				if at >= from && at < i {
					return from, i, true
				}
				inStr = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' || ch == '`' {
			// An apostrophe inside a word ("client's") is not a quote.
			if ch == '\'' && i > 0 && isLetter(line[i-1]) {
				continue
			}
			inStr, from = ch, i+1
		}
	}
	if inStr != 0 && at >= from { // string runs past the end of the line
		return from, len(line), true
	}
	return 0, 0, false
}

// proseWords counts plain words (letters only, two or more) in s.
func proseWords(s string) int {
	n := 0
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' }) {
		w = strings.Trim(w, ".,;:!?()\"'`")
		if len(w) < 2 {
			continue
		}
		word := true
		for i := 0; i < len(w); i++ {
			if !isLetter(w[i]) && w[i] != '\'' {
				word = false
				break
			}
		}
		if word {
			n++
		}
	}
	return n
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
