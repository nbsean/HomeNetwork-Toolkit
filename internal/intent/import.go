package intent

import (
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// V3Input is the subset of a parsed v3 secrets.yaml that import-v3 moves to
// v4. The caller parses the v3 file (strict v3 parser) and fills it in.
type V3Input struct {
	Primary         string
	Backups         []V3Backup
	Nodes           []map[string]string
	PersonalDomains []string
	// Present lists which retained-in-v3 fields carry a value.
	Present map[string]bool
}

// V3Backup is one subscriptions.backups entry.
type V3Backup struct{ Name, URL string }

// RetainedV3 are the v3 fields this import never moves; they keep working
// from the v3 file and are listed in every import report.
var RetainedV3 = []string{"gist.token", "gist.raw_url", "gist.rules", "gist_landing_url", "high_risk_domains",
	"controller_secret", "controller_bind", "proxy_bind"}

// NewCred is one credential the import creates.
type NewCred struct {
	Ref  string
	Cred vault.Cred
}

// Import is the import-v3 plan: the intent document, the credentials to
// store, and any findings (paths into the v3 file, codes only).
type Import struct {
	Doc    map[string]any
	Creds  []NewCred
	Errors vault.ValidationErrors
}

// ImportV3 converts v3 input into a v4 plan. It never returns credential
// values in Errors.
func ImportV3(in V3Input) Import {
	im := Import{Errors: vault.ValidationErrors{}}
	used := map[string]bool{}
	airports := im.importSubscriptions(in, used)
	nodes := im.importNodes(in.Nodes, used)
	doc := map[string]any{"schema_version": SchemaVersion, "airports": airports, "self_nodes": nodes, "personal_ref": nil}
	if len(in.PersonalDomains) > 0 {
		v := strings.Join(in.PersonalDomains, "\n")
		if c, errs := vault.Validate(vault.TypeDomainList, &v, nil); len(errs) == 0 {
			im.Creds = append(im.Creds, NewCred{Ref: "personal_domains", Cred: c})
			doc["personal_ref"] = "personal_domains"
		} else {
			im.add("personal_domains", errs)
		}
	}
	im.Doc = doc
	return im
}

func (im *Import) add(path string, errs vault.ValidationErrors) {
	for _, e := range errs {
		im.Errors = append(im.Errors, vault.FieldError{Path: path + "." + strings.TrimPrefix(e.Path, "fields."), Code: e.Code})
	}
}

func (im *Import) importSubscriptions(in V3Input, used map[string]bool) []any {
	out := []any{}
	type sub struct{ name, url, path string }
	subs := []sub{}
	if in.Primary != "" {
		subs = append(subs, sub{"primary", in.Primary, "subscriptions.primary"})
	}
	for i, b := range in.Backups {
		subs = append(subs, sub{b.Name, b.URL, "subscriptions.backups[" + strconv.Itoa(i) + "]"})
	}
	if len(subs) == 0 {
		im.Errors = append(im.Errors, vault.FieldError{Path: "subscriptions.primary", Code: vault.CodeRequired})
	}
	if len(subs) > MaxAirports {
		im.Errors = append(im.Errors, vault.FieldError{Path: "subscriptions.backups", Code: vault.CodeCount})
		subs = subs[:MaxAirports]
	}
	for i, s := range subs {
		id := uniqueID(s.name, "sub", used)
		u := s.url
		c, errs := vault.Validate(vault.TypeURL, &u, nil)
		if len(errs) > 0 {
			im.Errors = append(im.Errors, vault.FieldError{Path: s.path, Code: errs[0].Code})
			continue
		}
		ref := "sub_" + id
		im.Creds = append(im.Creds, NewCred{Ref: ref, Cred: c})
		out = append(out, map[string]any{"id": id, "role": "standard", "priority": i + 1, "subscription_ref": ref})
	}
	return out
}

func (im *Import) importNodes(nodes []map[string]string, used map[string]bool) []any {
	out := []any{}
	if len(nodes) > MaxSelfNodes {
		im.Errors = append(im.Errors, vault.FieldError{Path: "vps_nodes", Code: vault.CodeCount})
		nodes = nodes[:MaxSelfNodes]
	}
	for i, n := range nodes {
		p := "vps_nodes[" + strconv.Itoa(i) + "]"
		region := n["region"]
		if !inSet(region, Regions) {
			im.Errors = append(im.Errors, vault.FieldError{Path: p + ".region", Code: vault.CodeEnum})
			continue
		}
		fields, ok := v3NodeFields(n)
		if !ok {
			im.Errors = append(im.Errors, vault.FieldError{Path: p + ".type", Code: vault.CodeEnum})
			continue
		}
		c, errs := vault.Validate(vault.TypeNode, nil, fields)
		if len(errs) > 0 {
			im.add(p, errs)
			continue
		}
		id := uniqueID(n["name"], "node", used)
		ref := "node_" + id
		im.Creds = append(im.Creds, NewCred{Ref: ref, Cred: c})
		sn := map[string]any{"id": id, "region": region, "node_ref": ref, "mode": "direct", "via": nil}
		if strings.TrimSpace(n["relay_group"]) != "" {
			sn["mode"], sn["via"] = "relay", map[string]any{"role": "standard"}
		}
		out = append(out, sn)
	}
	return out
}

// v3NodeFields maps a v3 node to v4 node credential fields.
func v3NodeFields(n map[string]string) (map[string]string, bool) {
	f := map[string]string{"server": n["server"], "port": n["port"]}
	if n["sni"] != "" {
		f["sni"] = n["sni"]
	}
	switch n["type"] {
	case "", "vless":
		f["protocol"] = "vless-reality"
		f["uuid"], f["public_key"], f["flow"], f["fingerprint"] = n["uuid"], n["public_key"], "xtls-rprx-vision", "chrome"
		if n["short_id"] != "" {
			f["short_id"] = n["short_id"]
		}
	case "anytls":
		f["protocol"] = "anytls"
		f["password"] = n["password"]
		if fp := n["client_fingerprint"]; fp != "" {
			f["fingerprint"] = fp
		}
	default:
		return nil, false
	}
	return f, true
}

func inSet(s string, set []string) bool {
	for _, x := range set {
		if s == x {
			return true
		}
	}
	return false
}

// uniqueID normalizes a v3 name into an ID (lowercase, [a-z0-9_], starting
// with a letter, at most 12 characters so the ref stays within 32), unique
// across the import.
func uniqueID(name, fallback string, used map[string]bool) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0:
			b.WriteByte('_')
		}
	}
	id := strings.Trim(b.String(), "_")
	if id == "" || id[0] < 'a' || id[0] > 'z' {
		id = fallback + "_" + id
	}
	id = strings.TrimRight(truncate(id, 12), "_")
	base := id
	for n := 2; used[id] || !reID.MatchString(id); n++ {
		id = truncate(base, 12-len(strconv.Itoa(n))) + strconv.Itoa(n)
	}
	used[id] = true
	return id
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
