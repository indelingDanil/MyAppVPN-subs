package pipeline

import (
	"net/netip"
	"strings"

	"github.com/indelingDanil/MyAppVPN-subs/internal/ruvantage"
	"github.com/indelingDanil/MyAppVPN-subs/internal/vless"
)

// RUWhitelistSNI lists domain suffixes that Russian mobile "whitelist" networks tend to let
// through. A config whose SNI equals one of them or is a subdomain of one looks like normal
// local traffic to the DPI. Matching is exact-or-subdomain (see SNIInList).
var RUWhitelistSNI = []string{
	"yandex.ru", "ya.ru", "yandex.net", "yastatic.net", "vk.com", "vk.ru", "userapi.com",
	"vkuser.net", "mail.ru", "ok.ru", "okcdn.ru", "max.ru", "x5.ru", "sberbank.ru", "sber.ru",
	"gosuslugi.ru", "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "kinopoisk.ru",
	"rutube.ru", "mts.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru", "rambler.ru", "dzen.ru",
}

// junkTLDs are TLDs that are never public; an SNI ending in one (or any label "rkn") is a
// joke/placeholder name that DPI fingerprints trivially.
var junkTLDs = map[string]bool{
	"rkn": true, "local": true, "lan": true, "test": true, "invalid": true,
	"localhost": true, "internal": true, "example": true,
}

// Rank-score weights (see RankScore). The US validators cannot see Russian blocking, so the
// score estimates how likely a config is to survive RU DPI and mobile SNI/IP whitelists.
// Higher is better; a weight only reorders, nothing is dropped. Full table:
//
//	signal                                    weight   data
//	port 443 / any other port                 +2 / -2  link
//	tcp, raw, xhttp, splithttp (ws: tls+443)  +1       link
//	grpc                                      -2       link
//	SNI in RU whitelist (built-in + dataset)  +3       link, whitelist.txt
//	junk SNI (label "rkn", non-public TLD)    -3       link
//	server IP in an RU whitelist network      +5       cidrwhitelist.txt, ipwhitelist.txt
//	listed by an RU-checked source            +3       registry/pinned.txt tag ru-checked
//	burned hoster (high / lower confidence)   -2 / -1  GeoLite2-ASN
//	brand SNI on a non-brand ASN              -1       GeoLite2-ASN
//	128 KB transfer ok / fail                 +4 / -8  validate stage 3 (US runners)
//	RU-vantage TCP partial                    -1       Globalping / check-host
//	RU-vantage TCP blocked                    -38      Globalping / check-host
//
// Unblocked configs score scoreMin..scoreMax (-19..+18); a blocked one scores at most -20.
const (
	scorePort443  = 2  // port 443 gains this, any other port loses it: 443 is what DPI expects for TLS
	scoreTransOK  = 1  // tcp / raw / xhttp / splithttp, or ws over TLS on 443: plain-looking HTTPS flows
	scoreTransBad = -2 // grpc: a distinctive HTTP/2 pattern, often throttled in RU
	scoreRUSNI    = 3  // SNI in the RU whitelist (built-in + dataset): looks like local traffic
	scoreJunkSNI  = -3 // obviously fake SNI: trivially fingerprinted

	// Server IP inside an RU mobile whitelist network: whitelist mode is default-deny by
	// destination IP, so this outweighs every link signal, the SNI bonus included.
	scoreCIDR = 5
	// Listed by an upstream that tests from inside Russia (registry.TagRUChecked): real-world
	// evidence, weighs as much as a whitelist SNI.
	scoreRUChecked = 3

	scoreBurnedHigh    = -2 // hoster repeatedly reported blocked/frozen from RU (BurnedHosters, High)
	scoreBurnedLow     = -1 // common suspect hoster, fewer reports
	scoreBrandMismatch = -1 // big-brand SNI on a random VPS: a mismatch DPI can spot (BrandSNIs)

	// 128 KB download through the proxy (validate stage 3): a pass is the best US-side evidence
	// that a config carries real traffic; a fail (stall/break mid-download) sinks it below most
	// untested configs. Still kept: it fills the lists when nothing better is left.
	scoreTransferOK   = 4
	scoreTransferFail = -8

	scoreRUPartial = -1 // some RU probes could not TCP-connect: per-ISP blocking or probe noise

	scoreMax = scorePort443 + scoreTransOK + scoreRUSNI + scoreCIDR + scoreRUChecked + scoreTransferOK
	scoreMin = -scorePort443 + scoreTransBad + scoreJunkSNI + scoreBurnedHigh + scoreBrandMismatch +
		scoreTransferFail + scoreRUPartial
	// No RU probe could TCP-connect: the IP is blocked in Russia, so the config ranks below every
	// unblocked one whatever else it has (it stays in the lists as a last resort).
	scoreRUBlocked = scoreMin - scoreMax - 1
)

// Signals is everything the rank score knows about one alive config.
type Signals struct {
	Cfg       *vless.Config     // the parsed link: port, transport, security, SNI
	Whitelist *Whitelist        // RU whitelist data; nil = built-in SNI list only
	CIDR      bool              // server IP in a whitelisted network (Whitelist.HasIP)
	ASN       uint              // server (entry) IP's ASN, 0 = unknown
	RUChecked bool              // Candidate.RUChecked
	Transfer  string            // Candidate.Transfer: TransferOK, TransferFail, "" = untested
	RU        ruvantage.Verdict // RU-vantage TCP verdict, Unknown = not checked
}

// RankScore is the one score Rank sorts by: the sum of the weights above for the signals a
// config has. Missing data (no whitelist, no ASN db, untested transfer, no RU check) adds 0.
func RankScore(s Signals) int {
	c := s.Cfg
	n := 0
	if c.Port == 443 {
		n += scorePort443
	} else {
		n -= scorePort443
	}
	switch c.Transport {
	case "tcp", "raw", "xhttp", "splithttp":
		n += scoreTransOK
	case "ws":
		if c.Security == "tls" && c.Port == 443 {
			n += scoreTransOK
		}
	case "grpc":
		n += scoreTransBad
	}
	sni := SNIOf(c)
	if s.Whitelist.HasSNI(sni) {
		n += scoreRUSNI
	}
	if JunkSNI(sni) {
		n += scoreJunkSNI
	}
	if s.CIDR {
		n += scoreCIDR
	}
	if s.RUChecked {
		n += scoreRUChecked
	}
	if h, ok := BurnedHosters[s.ASN]; ok && s.ASN != 0 {
		if h.High {
			n += scoreBurnedHigh
		} else {
			n += scoreBurnedLow
		}
	}
	if BrandMismatch(s.ASN, sni) {
		n += scoreBrandMismatch
	}
	switch s.Transfer {
	case TransferOK:
		n += scoreTransferOK
	case TransferFail:
		n += scoreTransferFail
	}
	switch s.RU {
	case ruvantage.Blocked:
		n += scoreRUBlocked
	case ruvantage.Partial:
		n += scoreRUPartial
	}
	return n
}

// SNIInList reports whether sni equals a suffix in list or is a subdomain of it.
func SNIInList(sni string, list []string) bool {
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	if sni == "" {
		return false
	}
	for _, d := range list {
		if sni == d || strings.HasSuffix(sni, "."+d) {
			return true
		}
	}
	return false
}

// JunkSNI reports whether sni is an obviously fake name: a label "rkn" or a non-public TLD.
func JunkSNI(sni string) bool {
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	if sni == "" {
		return false
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return false
	}
	labels := strings.Split(sni, ".")
	for _, l := range labels {
		if l == "rkn" {
			return true
		}
	}
	return junkTLDs[labels[len(labels)-1]]
}

// SNIOf returns the TLS/REALITY server name of a config: sni, else (for tls) the Host header
// param, else the host itself when it is a domain. Empty when unknown.
func SNIOf(c *vless.Config) string {
	if v := strings.TrimSpace(c.Params["sni"]); v != "" {
		return strings.ToLower(v)
	}
	if v := strings.TrimSpace(c.Params["host"]); v != "" && c.Security == "tls" {
		return strings.ToLower(v)
	}
	if _, err := netip.ParseAddr(c.Host); err != nil {
		return strings.ToLower(c.Host)
	}
	return ""
}

// hostKey identifies the physical server: the IP the validator connected to, else the host.
func hostKey(it ranked) string {
	if it.IP != "" {
		return it.IP
	}
	return strings.ToLower(it.Host)
}

// caps limits a diversity-aware selection. Zero means unlimited.
type caps struct {
	max, perCountry, perHost, perSNI, perASN int
}

// pick walks items in rank order and keeps those that fit the caps; skipped ones fall
// through to later candidates. perSNI applies to REALITY entries only; perASN to entries with
// a known ASN only. only filters entries.
func pick(items []ranked, c caps, only func(ranked) bool) []ranked {
	var out []ranked
	cc, host, sni, asn := map[string]int{}, map[string]int{}, map[string]int{}, map[uint]int{}
	for _, it := range items {
		if c.max > 0 && len(out) >= c.max {
			break
		}
		if only != nil && !only(it) {
			continue
		}
		if c.perCountry > 0 && cc[it.CC] >= c.perCountry {
			continue
		}
		hk := hostKey(it)
		if c.perHost > 0 && host[hk] >= c.perHost {
			continue
		}
		realitySNI := it.Security == "reality" && it.SNI != ""
		if c.perSNI > 0 && realitySNI && sni[it.SNI] >= c.perSNI {
			continue
		}
		if c.perASN > 0 && it.ASN != 0 && asn[it.ASN] >= c.perASN {
			continue
		}
		out = append(out, it)
		cc[it.CC]++
		host[hk]++
		if realitySNI {
			sni[it.SNI]++
		}
		if it.ASN != 0 {
			asn[it.ASN]++
		}
	}
	return out
}

// topUp fills a capped selection up to c.max with the entries pick skipped, in rank order,
// still honouring only and the per-country cap. It lifts the caps in two passes: first the
// SNI/ASN caps (the per-host cap still holds, so the fill stays spread over servers), then
// the per-host cap too. The file stays full and the over-cap entries land at its end.
func topUp(items, chosen []ranked, c caps, only func(ranked) bool) []ranked {
	if c.max > 0 && len(chosen) >= c.max {
		return chosen
	}
	in := make(map[string]bool, len(chosen))
	cc, host := map[string]int{}, map[string]int{}
	for _, it := range chosen {
		in[it.Key] = true
		cc[it.CC]++
		host[hostKey(it)]++
	}
	out := chosen
	for _, perHost := range []int{c.perHost, 0} {
		for _, it := range items {
			if c.max > 0 && len(out) >= c.max {
				return out
			}
			if in[it.Key] || (only != nil && !only(it)) {
				continue
			}
			if c.perCountry > 0 && cc[it.CC] >= c.perCountry {
				continue
			}
			hk := hostKey(it)
			if perHost > 0 && host[hk] >= perHost {
				continue
			}
			out = append(out, it)
			in[it.Key] = true
			cc[it.CC]++
			host[hk]++
		}
		if perHost == 0 {
			break
		}
	}
	return out
}

// pickRelaxed is pick, but when the capped result has fewer than minTotal entries it falls
// back to the same selection without the host/SNI/ASN caps (country caps stay). The result is
// then topped up to c.max (see topUp).
func pickRelaxed(items []ranked, c caps, minTotal int, only func(ranked) bool) []ranked {
	out := pick(items, c, only)
	if len(out) < minTotal && (c.perHost > 0 || c.perSNI > 0 || c.perASN > 0) {
		r := c
		r.perHost, r.perSNI, r.perASN = 0, 0, 0
		out = pick(items, r, only)
	}
	return topUp(items, out, c, only)
}

// isMobile is the mobile.txt rule (any exit country, RU included; the caller drops UA): server
// IP in an RU whitelist network on any port (whitelist mode gates by destination IP), or port
// 443 with an RU-whitelist SNI, or an entry of an RU-checked whitelist list (its author tested
// it inside Russia). Never a server the RU-vantage check found blocked.
func isMobile(it ranked, w *Whitelist) bool {
	if it.RU == ruvantage.Blocked {
		return false
	}
	return it.CIDR || it.RUWhitelist || (it.Port == 443 && w.HasSNI(it.SNI))
}

// mobileFirst returns items with the strongest whitelist evidence first (RU-checked whitelist
// entries and CIDR hits), rank order kept inside each group.
func mobileFirst(items []ranked) []ranked {
	strong := func(it ranked) bool { return it.CIDR || it.RUWhitelist }
	out := make([]ranked, 0, len(items))
	for _, it := range items {
		if strong(it) {
			out = append(out, it)
		}
	}
	for _, it := range items {
		if !strong(it) {
			out = append(out, it)
		}
	}
	return out
}
