package pipeline

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRankScoreASN(t *testing.T) {
	cases := []struct {
		asn  uint
		sni  string
		want int
	}{
		{0, "www.apple.com", 0},              // unknown ASN: no opinion
		{24940, "music.yandex.ru", -2},       // Hetzner
		{31898, "ya.ru", -1},                 // Oracle: lower confidence
		{12345, "www.apple.com", -1},         // brand SNI on a random network
		{24940, "www.cloudflare.com", -3},    // both
		{13335, "www.cloudflare.com", 0},     // Cloudflare SNI on Cloudflare
		{20940, "www.apple.com", 0},          // Apple via Akamai edge
		{16509, "www.amazon.com", -2},        // AWS: burned, but no brand mismatch
		{12345, "cloudflare.com.evil.io", 0}, // not the brand
		{12345, "", 0},
	}
	for _, c := range cases {
		if got := asnPart(t, c.asn, c.sni); got != c.want {
			t.Errorf("ASN part (%d, %q) = %d want %d", c.asn, c.sni, got, c.want)
		}
	}
}

func rka(key, cc string, asn uint) ranked {
	r := rk(key, key+".com", "x.com", "tls")
	r.CC, r.ASN = cc, asn
	return r
}

func TestPickPerASN(t *testing.T) {
	var items []ranked
	for i := 0; i < 5; i++ {
		items = append(items, rka("h"+strconv.Itoa(i), "DE", 24940))
	}
	items = append(items, rka("u1", "DE", 0), rka("u2", "DE", 0), rka("o", "DE", 777))
	got := pick(items, caps{perASN: 2}, nil)
	if len(got) != 5 { // 2 Hetzner + 2 unknown (never capped) + 1 other
		t.Fatalf("perASN: %d want 5", len(got))
	}
	if got := pickRelaxed(items, caps{perASN: 2}, 7, nil); len(got) != 8 {
		t.Fatalf("relaxed: %d want 8", len(got))
	}
}

func TestTopUpKeepsCountryCap(t *testing.T) {
	var items []ranked
	for i := 0; i < 6; i++ {
		items = append(items, rka("de"+strconv.Itoa(i), "DE", 24940))
	}
	for i := 0; i < 3; i++ {
		items = append(items, rka("nl"+strconv.Itoa(i), "NL", 777))
	}
	c := caps{max: 7, perCountry: 4, perASN: 1}
	got := pickRelaxed(items, c, 1, nil)
	var keys []string
	for _, it := range got {
		keys = append(keys, it.Key)
	}
	// capped: de0, nl0; top-up in rank order: de1 de2 de3 (DE cap 4), then nl1 nl2 → 7
	if want := "de0 nl0 de1 de2 de3 nl1 nl2"; strings.Join(keys, " ") != want {
		t.Fatalf("got %s want %s", strings.Join(keys, " "), want)
	}
	c.max = 3
	if got := pickRelaxed(items, c, 1, nil); len(got) != 3 {
		t.Fatalf("max: %d", len(got))
	}
}

func TestPublishASN(t *testing.T) {
	dir := t.TempDir()
	var alive []Candidate
	add := func(i int, ip, sni string) {
		alive = append(alive, Candidate{
			Key: "k" + strconv.Itoa(i), Host: ip, Port: 443, Security: "reality", Transport: "tcp", DelayMs: 100 + i, ExitCC: "DE",
			URI: "vless://" + testUUID + "@" + ip + ":443?security=reality&pbk=p" + strconv.Itoa(i) + "&sni=" + sni,
		})
	}
	// fast Hetzner servers with an apple SNI, slower clean ones with a neutral SNI
	for i := 0; i < 4; i++ {
		add(i, "10.0.0."+strconv.Itoa(i+1), "www.apple.com")
	}
	for i := 4; i < 8; i++ {
		add(i, "10.0.1."+strconv.Itoa(i), "dl.example.org")
	}
	if err := writeJSONL(AlivePath(dir), alive); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	lookup := func(ip string) (uint, string) {
		if strings.HasPrefix(ip, "10.0.0.") {
			return 24940, "Hetzner Online GmbH"
		}
		return 64500, "Small Host"
	}
	opt := PublishOptions{OutDir: out, MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, PerHost: 2, PerASN: 2, SourcesUsed: 1, asnLookup: lookup}
	if _, err := Publish(dir, opt, time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "vless.txt"))
	vl := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(vl) != 8 {
		t.Fatalf("vless.txt %d lines, want 8 (top-up)", len(vl))
	}
	// order: 2 clean (ASN cap 2), 2 Hetzner (cap 2), then top-up: 2 clean, 2 Hetzner
	pattern := ""
	for _, l := range vl {
		if strings.Contains(l, "@10.0.0.") {
			pattern += "H"
		} else {
			pattern += "c"
		}
	}
	if pattern != "ccHHccHH" {
		t.Errorf("order %s want ccHHccHH", pattern)
	}
	sm, _ := os.ReadFile(filepath.Join(out, "stats.md"))
	if !strings.Contains(string(sm), "| AS24940 | Hetzner Online GmbH | 4 | yes |") || !strings.Contains(string(sm), "| AS64500 | Small Host | 4 |  |") {
		t.Errorf("stats.md ASN table missing:\n%s", sm)
	}
}
