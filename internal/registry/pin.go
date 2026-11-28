package registry

import (
	"fmt"
	"strings"
	"time"
)

// Source tags, set from pinned.txt annotations (see ParsePin).
const (
	// TagRUChecked: the upstream tests its configs from a server inside Russia before
	// publishing (igareck/vpn-configs-for-russia). Our US runners can't see RU-side
	// blocking, so this is the strongest "works in Russia" signal we have.
	TagRUChecked = "ru-checked"
	// TagWhitelist: the file is an RU mobile-whitelist list (configs meant to pass SNI/CIDR
	// whitelists). Together with TagRUChecked its configs are mobile.txt-eligible.
	TagWhitelist = "whitelist"
)

var knownTags = map[string]bool{TagRUChecked: true, TagWhitelist: true}

// Pin is one parsed pinned.txt line:
//
//	<url> [tag ...] [mirror=<url> ...]
//
// Tags are TagRUChecked / TagWhitelist; unknown words are ignored. Mirrors are fallback
// URLs serving the same file, tried in order when the URL itself fails.
type Pin struct {
	URL     string
	Tags    []string
	Mirrors []string
}

// ParsePin parses one non-comment pinned.txt line. ok is false when the URL is invalid.
func ParsePin(line string) (Pin, bool) {
	if i := strings.Index(line, " #"); i >= 0 { // trailing comment
		line = line[:i]
	}
	f := strings.Fields(line)
	if len(f) == 0 {
		return Pin{}, false
	}
	n, ok := NormalizeURL(f[0])
	if !ok {
		return Pin{}, false
	}
	p := Pin{URL: n}
	for _, w := range f[1:] {
		if m, isMirror := strings.CutPrefix(w, "mirror="); isMirror {
			if mn, ok := NormalizeURL(m); ok && mn != n {
				p.Mirrors = append(p.Mirrors, mn)
			}
			continue
		}
		if t := strings.ToLower(w); knownTags[t] && !hasString(p.Tags, t) {
			p.Tags = append(p.Tags, t)
		}
	}
	return p, true
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// HasTag reports whether the source carries tag t.
func (s *Source) HasTag(t string) bool { return hasString(s.Tags, t) }

// unblocked drops blocklisted URLs.
func (r *Registry) unblocked(urls []string) []string {
	var out []string
	for _, u := range urls {
		if !r.Blocked(u) {
			out = append(out, u)
		}
	}
	return out
}

// Fetch-failure backoff (rjsxrd-style eviction, re-enabled automatically): after
// BackoffFails consecutive failed fetches (network errors, 5xx, 429 — not 404/410/451, see
// MarkGone) a source rests for BackoffBase, doubling with every further failure up to
// BackoffMax, then gets one retry. A successful fetch resets FailStreak and re-enables it.
// Non-pinned sources are still pruned at PruneFails; pinned ones are retried forever.
const (
	BackoffFails = 3
	BackoffBase  = 6 * time.Hour
	BackoffMax   = 48 * time.Hour
)

// BackoffUntil returns when the source may be fetched again (zero = now).
func (s *Source) BackoffUntil() time.Time {
	if s.FailStreak < BackoffFails || s.LastFetch.IsZero() {
		return time.Time{}
	}
	d := BackoffBase
	for i := BackoffFails; i < s.FailStreak && d < BackoffMax; i++ {
		d *= 2
	}
	return s.LastFetch.Add(min(d, BackoffMax))
}

// BackingOff reports whether the source is resting after repeated fetch failures.
func (s *Source) BackingOff(now time.Time) bool {
	u := s.BackoffUntil()
	return !u.IsZero() && now.Before(u)
}

// BackoffReason describes the backoff for excluded.json / stats.md.
func (s *Source) BackoffReason() string {
	return fmt.Sprintf("failed %d fetches in a row, retry after %s", s.FailStreak, s.BackoffUntil().UTC().Format("2006-01-02 15:04"))
}
