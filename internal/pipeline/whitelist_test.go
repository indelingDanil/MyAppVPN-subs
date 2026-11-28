package pipeline

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustSet(t *testing.T, text string) (*PrefixSet, int) {
	t.Helper()
	ps, bad, err := ParsePrefixes(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return NewPrefixSet(ps), bad
}

func TestPrefixSetContains(t *testing.T) {
	s, bad := mustSet(t, `# header from the mirror
2.63.0.0/17
2.63.128.0/18
10.1.2.77/24   # not masked: becomes 10.1.2.0/24
5.5.5.5
garbage
1.2.3.4/33
0.0.0.0/0
::ffff:0.0.0.0/96
2a00:1450::/32
::ffff:9.9.9.0/120

`)
	if bad != 4 { // garbage, /33, /0, mapped /96 (= v4 /0)
		t.Errorf("bad = %d want 4", bad)
	}
	for ip, want := range map[string]bool{
		"2.63.0.0": true, "2.63.127.255": true, "2.63.191.255": true, "2.63.192.0": false,
		"2.62.255.255": false, "10.1.2.0": true, "10.1.2.255": true, "10.1.3.0": false,
		"5.5.5.5": true, "5.5.5.4": false, "5.5.5.6": false, "::ffff:5.5.5.5": true,
		"2a00:1450:4001::1": true, "2a00:1451::": false, "9.9.9.200": true, "9.9.8.255": false,
		"8.8.8.8": false, "::1": false,
	} {
		if got := s.Contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Contains(%s) = %v want %v", ip, got, want)
		}
	}
	// 2.63.0.0/17 + 2.63.128.0/18 are adjacent → one range
	if n := len(s.v4); n != 4 {
		t.Errorf("v4 ranges = %d want 4 (merged)", n)
	}
	var nilSet *PrefixSet
	if nilSet.Contains(netip.MustParseAddr("2.63.0.1")) || nilSet.Len() != 0 {
		t.Error("nil set must match nothing")
	}
}

func TestPrefixSetOverlapsAndEdges(t *testing.T) {
	s, _ := mustSet(t, "10.0.0.0/8\n10.5.0.0/16\n10.255.255.255\n11.0.0.0/8\n255.255.255.255/32\n")
	if len(s.v4) != 2 {
		t.Fatalf("ranges = %d want 2: %+v", len(s.v4), s.v4)
	}
	for ip, want := range map[string]bool{"11.255.255.255": true, "12.0.0.0": false, "255.255.255.255": true, "9.255.255.255": false} {
		if s.Contains(netip.MustParseAddr(ip)) != want {
			t.Errorf("Contains(%s) != %v", ip, want)
		}
	}
}

func TestWhitelistLoadAndMatch(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(WhitelistCIDRFile, "# src\r\n95.163.0.0/16\r\n")
	write(WhitelistIPFile, "217.174.190.1\n")
	write(WhitelistSNIFile, "# hdr\n00.img.avito.st\nGosuslugi.RU.\nbad line\nlocalhost\n")
	w, notes := LoadWhitelist(dir)
	if len(notes) != 3 {
		t.Errorf("notes: %v", notes)
	}
	if w.CIDRs != 1 || w.IPs != 1 || w.Domains != 2 {
		t.Errorf("counts cidr=%d ip=%d dom=%d", w.CIDRs, w.IPs, w.Domains)
	}
	for ip, want := range map[string]bool{"95.163.1.2": true, "217.174.190.1": true, "217.174.190.2": false, "[95.163.0.1]": true, "": false, "host.com": false} {
		if w.HasIP(ip) != want {
			t.Errorf("HasIP(%q) != %v", ip, want)
		}
	}
	for sni, want := range map[string]bool{
		"00.img.avito.st": true, "x.00.img.avito.st": true, "01.img.avito.st": false,
		"www.gosuslugi.ru": true, "music.yandex.ru": true /* built-in */, "www.apple.com": false, "": false,
	} {
		if w.HasSNI(sni) != want {
			t.Errorf("HasSNI(%q) != %v", sni, want)
		}
	}
	// nil / missing data: built-in SNI list only, no IP tagging
	var nw *Whitelist
	if nw.HasIP("95.163.1.2") || !nw.HasSNI("vk.com") || nw.HasSNI("00.img.avito.st") {
		t.Error("nil whitelist must fall back to the built-in SNI list")
	}
	empty, notes := LoadWhitelist(t.TempDir())
	if empty == nil || len(notes) != 3 || empty.HasIP("95.163.1.2") || !empty.HasSNI("ya.ru") {
		t.Errorf("missing files must be skipped, not fail: %v", notes)
	}
	if w, _ := LoadWhitelist(""); w != nil {
		t.Error("no dir → nil")
	}
}

func TestServerIP(t *testing.T) {
	for _, c := range []struct {
		c    Candidate
		want string
	}{
		{Candidate{Host: "a.com", IP: "1.2.3.4"}, "1.2.3.4"},
		{Candidate{Host: "5.6.7.8"}, "5.6.7.8"},
		{Candidate{Host: "[2a00::1]"}, "2a00::1"},
		{Candidate{Host: "a.com"}, ""},
	} {
		if got := serverIP(c.c); got != c.want {
			t.Errorf("serverIP(%+v) = %q want %q", c.c, got, c.want)
		}
	}
}
