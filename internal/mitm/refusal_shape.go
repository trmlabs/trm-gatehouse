package mitm

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/trmlabs/trm-gatehouse/internal/auditchain"
)

// Shape bounds: a refused path keeps at most this many segments and bytes, so a refusal row and its body stay small.
const (
	maxShapeSegments = 16
	maxShapeBytes    = 256
	maxNameSegment   = 20 // a segment this long is never kept, whatever its letters
	maxMixedSegment  = 8  // nor one longer than this that mixes letters and digits
)

var (
	shapeUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	shapeHex  = regexp.MustCompile(`^[0-9A-Fa-f]{12,}$`)
	shapeNum  = regexp.MustCompile(`^[0-9]+$`)
	// shapeWord is a word of a name: an optional leading letter, then capitalized or lower-case runs, short acronyms and short numbers.
	shapeWord  = regexp.MustCompile(`^[a-z]?(?:[A-Z][a-z]+|[a-z]{2,}|[A-Z]{1,5}|[0-9]{1,4})*$`)
	lowerRun   = regexp.MustCompile(`[a-z]+`)
	consonants = regexp.MustCompile(`[bcdfghjklmnpqrstvwxz]{5,}`)
	upperRun   = regexp.MustCompile(`[A-Z]{6,}`)
	digitRun   = regexp.MustCompile(`[0-9]+`)
	longDigit  = regexp.MustCompile(`[0-9]{5,}`)
	// Prefixes of common vendor tokens, matched without case.
	tokenPrefixes = []string{"sk-", "sk_", "pk_", "rk_", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "xox", "glpat-", "akia", "asia", "aiza", "eyj", "ya29."}
	telegramBot   = regexp.MustCompile(`^bot[0-9]+:`)
)

// shapeSeparators split a segment into the words of a name.
const shapeSeparators = "._~:-_"

// Placeholders a shaped path uses for a segment it does not keep.
var shapePlaceholders = map[string]bool{"{n}": true, "{uuid}": true, "{hex}": true, "{id}": true, "...": true}

// shapePath is a refused path safe to record and repeat: no query, ID-like or token-like segments replaced with a placeholder, and bounded in length.
// A segment in listed, the literal segments of the host's catalog path prefixes, is kept as written.
func shapePath(path string, listed map[string]bool) string {
	if path == "" || path == auditchain.PathUnmatched {
		return path
	}
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	if !strings.HasPrefix(path, "/") {
		return "invalid"
	}
	segments := strings.Split(path[1:], "/")
	var b strings.Builder
	for i, seg := range segments {
		next := "/" + seg
		if !listed[seg] {
			next = "/" + shapeSegment(seg)
		}
		if i >= maxShapeSegments || b.Len()+len(next) > maxShapeBytes-4 {
			b.WriteString("/...")
			break
		}
		b.WriteString(next)
	}
	return auditchain.PathField(b.String())
}

// shapeSegment keeps a segment that reads as a name and replaces anything else with the placeholder for its kind.
func shapeSegment(seg string) string {
	switch {
	case seg == "" || shapePlaceholders[seg]:
		return seg
	case shapeNum.MatchString(seg):
		return "{n}"
	case shapeUUID.MatchString(seg):
		return "{uuid}"
	case shapeHex.MatchString(seg) && strings.ContainsAny(seg, "0123456789") && strings.IndexFunc(seg, isHexLetter) >= 0:
		return "{hex}"
	case len(seg) >= maxNameSegment || mixedLong(seg) || tokenLike(seg):
		return "{id}"
	}
	return seg
}

// randomLooking reports a word as random text has it and names do not: five consonants in a row, two digit runs inside letters,
// a long lower-case run under a quarter vowels, or, in a long word, under 60% of it in lower-case runs of three or more or one without a vowel.
func randomLooking(w string) bool {
	if consonants.MatchString(w) {
		return true
	}
	interior := 0
	for _, r := range digitRun.FindAllStringIndex(w, -1) {
		if r[0] > 0 && r[1] < len(w) {
			interior++
		}
	}
	if interior >= 2 {
		return true
	}
	letters, vowelless := 0, 0
	for _, r := range lowerRun.FindAllString(w, -1) {
		vowels := len(r) - len(strings.Map(dropVowel, r))
		if len(r) >= 10 && 4*vowels < len(r) {
			return true
		}
		if len(r) >= 3 {
			letters += len(r)
			if vowels == 0 {
				vowelless++
			}
		}
	}
	return len(w) >= 12 && (letters*10 < len(w)*6 || vowelless >= 1)
}

func dropVowel(r rune) rune {
	if strings.ContainsRune("aeiouy", r) {
		return -1
	}
	return r
}

// mixedLong reports a segment over maxMixedSegment bytes holding both a letter and a digit.
func mixedLong(seg string) bool {
	return len(seg) > maxMixedSegment && strings.ContainsAny(seg, "0123456789") && strings.IndexFunc(seg, unicode.IsLetter) >= 0
}

func isHexLetter(r rune) bool { return r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' }

// tokenLike reports a segment with a character outside a name's, a vendor token prefix, or a word that does not read as one.
func tokenLike(seg string) bool {
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && strings.IndexByte(shapeSeparators, c) < 0 {
			return true
		}
	}
	lower := strings.ToLower(seg)
	for _, p := range tokenPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	if telegramBot.MatchString(lower) {
		return true
	}
	for _, w := range strings.FieldsFunc(seg, func(r rune) bool { return strings.ContainsRune(shapeSeparators, r) }) {
		if len(w) > 40 || !shapeWord.MatchString(w) || upperRun.MatchString(w) || longDigit.MatchString(w) || len(digitRun.FindAllString(w, -1)) > 2 || randomLooking(w) {
			return true
		}
	}
	return false
}
