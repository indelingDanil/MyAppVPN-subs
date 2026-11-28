package registry

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestParsePin(t *testing.T) {
	p, ok := ParsePin("https://github.com/o/r/blob/main/a.txt  ru-checked WhiteList bogus ru-checked " +
		"mirror=https://gitlab.com/o/r/-/raw/main/a.txt mirror=not-a-url mirror=https://raw.githubusercontent.com/o/r/main/a.txt # note")
	if !ok || p.URL != "https://raw.githubusercontent.com/o/r/main/a.txt" {
		t.Fatalf("url: %+v %v", p, ok)
	}
	if !reflect.DeepEqual(p.Tags, []string{TagRUChecked, TagWhitelist}) {
		t.Errorf("tags: %v", p.Tags)
	}
	// invalid and self-referencing mirrors are dropped
	if !reflect.DeepEqual(p.Mirrors, []string{"https://gitlab.com/o/r/-/raw/main/a.txt"}) {
		t.Errorf("mirrors: %v", p.Mirrors)
	}
	if p, ok := ParsePin("https://x.com/a.txt"); !ok || p.Tags != nil || p.Mirrors != nil {
		t.Errorf("plain line: %+v %v", p, ok)
	}
	if _, ok := ParsePin("not-a-url ru-checked"); ok {
		t.Error("bad URL accepted")
	}
}

func TestLoadPinAnnotations(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	writeFile(t, filepath.Join(dir, "pinned.txt"),
		"https://a.com/x.txt ru-checked whitelist mirror=https://m1.com/x.txt mirror=https://blocked.com/x.txt\r\n"+
			"https://a.com/x.txt\n"+ // duplicate pin: first one wins
			"https://b.com/y.txt\n")
	writeFile(t, filepath.Join(dir, "blocklist.txt"), "blocked.com\n")
	// sources.json and the state overlay carry stale tags; pinned.txt must win
	writeFile(t, filepath.Join(dir, "sources.json"),
		`[{"url":"https://b.com/y.txt","tags":["ru-checked"]},{"url":"https://c.com/z.txt","tags":["ru-checked"],"mirrors":["https://m.com/z.txt"]}]`)
	state := filepath.Join(dir, "state.json")
	writeFile(t, state, `[{"url":"https://a.com/x.txt","last_fetch":"2026-10-31T00:00:00Z","fail_streak":2,"tags":["whitelist"]}]`)
	r, err := Load(dir, state, now)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*Source{}
	for _, s := range r.Sources {
		by[s.URL] = s
	}
	a, b, c := by["https://a.com/x.txt"], by["https://b.com/y.txt"], by["https://c.com/z.txt"]
	if a == nil || b == nil || c == nil || len(r.Sources) != 3 {
		t.Fatalf("sources: %v", by)
	}
	if !a.Pinned || !a.HasTag(TagRUChecked) || !a.HasTag(TagWhitelist) || a.FailStreak != 2 {
		t.Errorf("a: %+v", a)
	}
	if !reflect.DeepEqual(a.Mirrors, []string{"https://m1.com/x.txt"}) {
		t.Errorf("a mirrors (blocked one must go): %v", a.Mirrors)
	}
	if !b.Pinned || b.Tags != nil || b.Mirrors != nil {
		t.Errorf("b: pinned without annotations must have no tags: %+v", b)
	}
	if c.Pinned || c.Tags != nil || c.Mirrors != nil {
		t.Errorf("c: non-pinned source must not keep tags/mirrors: %+v", c)
	}
}

func TestBackoff(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	s := &Source{URL: "https://a.com/x.txt", Pinned: true}
	for i := 0; i < BackoffFails-1; i++ {
		s.RecordFetch(t0, false, 0, 0)
	}
	if s.BackingOff(t0) {
		t.Fatal("backoff before BackoffFails failures")
	}
	s.RecordFetch(t0, false, 0, 0) // 3rd failure
	if !s.BackingOff(t0.Add(5*time.Hour)) || s.BackingOff(t0.Add(6*time.Hour)) {
		t.Errorf("3 fails: want 6h backoff, until %v", s.BackoffUntil())
	}
	t1 := t0.Add(6 * time.Hour)
	s.RecordFetch(t1, false, 0, 0) // retry failed → 12h
	if !s.BackingOff(t1.Add(11*time.Hour)) || s.BackingOff(t1.Add(12*time.Hour)) {
		t.Errorf("4 fails: want 12h, until %v", s.BackoffUntil())
	}
	s.FailStreak = 20
	if got := s.BackoffUntil().Sub(s.LastFetch); got != BackoffMax {
		t.Errorf("cap: %v", got)
	}
	s.RecordFetch(t1.Add(time.Hour), true, 1, 1) // success re-enables
	if s.BackingOff(t1.Add(time.Hour)) || s.FailStreak != 0 {
		t.Errorf("success must clear backoff: %+v", s)
	}
}
