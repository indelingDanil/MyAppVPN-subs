package pipeline

import (
	"net/netip"
	"strings"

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

// Survivability score weights (see Survivability).
const (
	scorePort443  = 2  // port 443 gains this, any other port loses it
	scoreTransOK  = 1  // tcp / raw / xhttp / splithttp, or ws over TLS on 443
	scoreTransBad = -2 // grpc
	scoreRUSNI    = 3  // SNI in RUWhitelistSNI
	scoreJunkSNI  = -3 // obviously fake SNI
)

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

// Survivability is a pure heuristic of how likely a config is to survive Russian mobile DPI
// and SNI/IP whitelists (the US validators cannot see that). Higher is better; it only
// demotes, nothing is dropped. Port 443 +2 / other -2; tcp, raw, xhttp (or ws+tls on 443) +1,
// grpc -2; whitelist SNI +3; junk SNI -3. Range -7..+6. Publish adds ASNScore (burned hoster,
// brand-SNI mismatch) when the server's ASN is known.
func Survivability(c *vless.Config) int {
	s := 0
	if c.Port == 443 {
		s += scorePort443
	} else {
		s -= scorePort443
	}
	switch c.Transport {
	case "tcp", "raw", "xhttp", "splithttp":
		s += scoreTransOK
	case "ws":
		if c.Security == "tls" && c.Port == 443 {
			s += scoreTransOK
		}
	case "grpc":
		s += scoreTransBad
	}
	sni := SNIOf(c)
	if SNIInList(sni, RUWhitelistSNI) {
		s += scoreRUSNI
	}
	if JunkSNI(sni) {
		s += scoreJunkSNI
	}
	return s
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
// still honouring only and the per-country cap (the host/SNI/ASN caps are what it lifts).
// The file stays full and the over-cap entries land at its end.
func topUp(items, chosen []ranked, c caps, only func(ranked) bool) []ranked {
	if c.max > 0 && len(chosen) >= c.max {
		return chosen
	}
	in := make(map[string]bool, len(chosen))
	cc := map[string]int{}
	for _, it := range chosen {
		in[it.Key] = true
		cc[it.CC]++
	}
	out := chosen
	for _, it := range items {
		if c.max > 0 && len(out) >= c.max {
			break
		}
		if in[it.Key] || (only != nil && !only(it)) {
			continue
		}
		if c.perCountry > 0 && cc[it.CC] >= c.perCountry {
			continue
		}
		out = append(out, it)
		in[it.Key] = true
		cc[it.CC]++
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

// isMobile: port 443 and an RU-whitelist SNI (any exit country, RU included).
func isMobile(it ranked) bool {
	return it.Port == 443 && SNIInList(it.SNI, RUWhitelistSNI)
}
