package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTransferComplete(t *testing.T) {
	const amount = 128000
	w := 12 * time.Second
	for _, c := range []struct {
		mbps float64
		want bool
	}{
		{50, true},      // finished in ~20 ms
		{0.1, true},     // 0.1 Mbps · 12 s = 150 KB ≥ 128 KB: finished inside the window
		{0.0125, false}, // ≈18.75 KB in the window: the TSPU-style freeze
		{0.08, false},   // 120 KB: stalled just short
		{0, false},      // nothing moved
	} {
		if got := transferComplete(c.mbps, w, amount); got != c.want {
			t.Errorf("transferComplete(%v) = %v want %v", c.mbps, got, c.want)
		}
	}
}

func TestDecodeXKDownload(t *testing.T) {
	r := decodeXK(map[string]any{"link": "x#mapps-0", "status": "passed", "delay": 300.0, "download": 12.5, "upload": 0.0})
	if r.Download != 12.5 {
		t.Fatalf("%+v", r)
	}
}

// fakeXK replaces the xray-knife exec with a function that answers per config URI.
// verdict maps URI → one jsonl record (without link); a URI not in the map gets no record.
func fakeXK(t *testing.T, verdict map[string]map[string]any, runErr error, gotArgs *[]string) {
	t.Helper()
	old := runXrayKnifeCmd
	t.Cleanup(func() { runXrayKnifeCmd = old })
	runXrayKnifeCmd = func(_ context.Context, _, _ string, args []string) error {
		*gotArgs = args
		in := args[slices.Index(args, "-f")+1]
		out := args[slices.Index(args, "-o")+1]
		b, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		var sb strings.Builder
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			uri, _, _ := strings.Cut(line, "#")
			v, ok := verdict[uri]
			if !ok {
				continue
			}
			rec := map[string]any{"link": line}
			for k, x := range v {
				rec[k] = x
			}
			j, _ := json.Marshal(rec)
			sb.Write(j)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(out, []byte(sb.String()), 0o644); err != nil {
			return err
		}
		return runErr
	}
}

func transferOpts(t *testing.T) ValidateOptions {
	exe, err := os.Executable() // any existing file: LookPath only has to resolve it
	if err != nil {
		t.Fatal(err)
	}
	return ValidateOptions{XrayKnife: exe, XKThreads: 10, XKTimeoutMs: 1000, XKURL: "https://x/generate_204",
		TransferMax: 4, TransferURL: "https://speed.example/__down?bytes=131072", TransferKB: 128, TransferSec: 12}
}

func TestTransferStage(t *testing.T) {
	alive := []Candidate{
		{Key: "ok", URI: "vless://ok", DelayMs: 100},
		{Key: "stall", URI: "vless://stall", DelayMs: 100},
		{Key: "dead", URI: "vless://dead", DelayMs: 100},
		{Key: "missing", URI: "vless://missing", DelayMs: 100},
		{Key: "capped", URI: "vless://capped", DelayMs: 9000}, // worst: beyond --transfer-max 4
	}
	var args []string
	fakeXK(t, map[string]map[string]any{
		"vless://ok":     {"status": "passed", "delay": 100.0, "download": 40.0},
		"vless://stall":  {"status": "passed", "delay": 100.0, "download": 0.0125},
		"vless://dead":   {"status": "failed", "delay": 0.0},
		"vless://capped": {"status": "passed", "delay": 100.0, "download": 40.0},
	}, nil, &args)

	tested, ok, err := transferStage(context.Background(), t.TempDir(), alive, History{}, transferOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	if tested != 4 || ok != 1 {
		t.Fatalf("tested=%d ok=%d", tested, ok)
	}
	want := map[string]string{"ok": TransferOK, "stall": TransferFail, "dead": TransferFail, "missing": TransferFail, "capped": ""}
	for _, c := range alive {
		if c.Transfer != want[c.Key] {
			t.Errorf("%s: transfer %q want %q", c.Key, c.Transfer, want[c.Key])
		}
	}
	if alive[0].DownMbps != 40 {
		t.Errorf("ok DownMbps = %v", alive[0].DownMbps)
	}
	joined := strings.Join(args, " ")
	for _, s := range []string{"--speedtest", "--speedtest-url https://speed.example/__down?bytes=131072", "--amount 128", "--speedtest-timeout 12", "--rip=false"} {
		if !strings.Contains(joined, s) {
			t.Errorf("args lack %q: %s", s, joined)
		}
	}
}

// A run cut short (xray-knife error) gives no verdict to configs it wrote nothing for.
func TestTransferStageIncompleteRun(t *testing.T) {
	alive := []Candidate{{Key: "ok", URI: "vless://ok"}, {Key: "missing", URI: "vless://missing"}}
	var args []string
	fakeXK(t, map[string]map[string]any{"vless://ok": {"status": "passed", "delay": 1.0, "download": 5.0}},
		errors.New("signal: killed"), &args)
	tested, ok, err := transferStage(context.Background(), t.TempDir(), alive, History{}, transferOpts(t))
	if err != nil || tested != 1 || ok != 1 {
		t.Fatalf("tested=%d ok=%d err=%v", tested, ok, err)
	}
	if alive[0].Transfer != TransferOK || alive[1].Transfer != "" {
		t.Fatalf("%+v", alive)
	}
}

// Transfer pass is a strong bonus, fail a strong demotion that still keeps the config.
func TestRankTransfer(t *testing.T) {
	mk := func(key, transfer string, surv int) ranked {
		c := Candidate{Key: key, Security: "reality", DelayMs: 100, Transfer: transfer}
		return ranked{Candidate: c, Score: surv + transferDelta(t, transfer)}
	}
	items := []ranked{
		mk("best-but-stalls", TransferFail, 6), // 6-8 = -2
		mk("plain-untested", "", 3),            // 3
		mk("plain-ok", TransferOK, 3),          // 7
		mk("odd-port-untested", "", -3),        // -3
	}
	Rank(items)
	var got []string
	for _, it := range items {
		got = append(got, it.Key)
	}
	if want := "plain-ok plain-untested best-but-stalls odd-port-untested"; strings.Join(got, " ") != want {
		t.Fatalf("got %s want %s", strings.Join(got, " "), want)
	}
}
