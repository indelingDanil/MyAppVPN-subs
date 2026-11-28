package geo

import "net/netip"

// asnRecord is the GeoLite2-ASN schema.
type asnRecord struct {
	Number uint   `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// ASN returns the autonomous system number and organisation for ip, read from a
// GeoLite2-ASN mmdb opened with Open. It answers 0, "" for a nil DB, a non-IP string, an
// unknown address or a database without ASN data (e.g. a Country db).
func (d *DB) ASN(ip string) (uint, string) {
	if d == nil || d.r == nil {
		return 0, ""
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return 0, ""
	}
	var rec asnRecord
	if err := d.r.Lookup(a.Unmap()).Decode(&rec); err != nil {
		return 0, ""
	}
	return rec.Number, rec.Org
}
