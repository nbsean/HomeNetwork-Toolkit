//go:build linux

package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `homenet intent show|validate|import-v3` and `homenet secret list`.

type cliCfg struct {
	t        *testing.T
	etc, sec string
	env      []string
}

func newCLICfg(t *testing.T) *cliCfg {
	root := t.TempDir()
	c := &cliCfg{t: t, etc: filepath.Join(root, "etc"), sec: filepath.Join(root, "secrets.yaml")}
	c.env = []string{"HOMENET_ETC=" + c.etc, "SECRETS_FILE=" + c.sec}
	return c
}

func (c *cliCfg) run(args ...string) (map[string]any, string, int) {
	c.t.Helper()
	out, errOut, rc := cliRun(c.t, c.env, args...)
	var m map[string]any
	if strings.TrimSpace(out) != "" {
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			c.t.Fatalf("%v: not JSON", args)
		}
	}
	return m, out + errOut, rc
}

// v3Secrets is a synthetic v3 file with one subscription, one backup and
// one node, plus fields that stay in v3.
func v3Secrets() string {
	return strings.Join([]string{
		`controller_secret: "CANARYcontrollerSecret123"`,
		`subscriptions:`,
		`  primary: "https://p.example.invalid/sub?k=CANARYP"`,
		`  backups:`,
		`    - name: "Backup One"`,
		`      url: "https://b.example.invalid/sub?k=CANARYB"`,
		`vps_nodes:`,
		`  - name: "LAX"`,
		`    region: "US"`,
		`    server: "198.51.100.12"`,
		`    port: "443"`,
		`    uuid: "11111111-2222-4333-` + `8444-555555555555"`,
		`    sni: "www.example.invalid"`,
		`    public_key: "` + strings.Repeat("A", 43) + `"`,
		`    short_id: "01234567"`,
		`personal_domains:`,
		`  - "me.example.invalid"`,
	}, "\n") + "\n"
}

func assertCLINoCanary(t *testing.T, where, s string) {
	t.Helper()
	for _, c := range []string{"CANARY", "11111111-2222", "198.51.100.12", "example.invalid/sub"} {
		if strings.Contains(s, c) {
			t.Fatalf("%s: output carries credential content", where)
		}
	}
}

func TestCLIIntentImportV3DryRunWritesNothing(t *testing.T) {
	c := newCLICfg(t)
	os.WriteFile(c.sec, []byte(v3Secrets()), 0o600)
	m, all, rc := c.run("intent", "import-v3", "--dry-run")
	if rc != 0 || m["ok"] != true || m["dry_run"] != true {
		t.Fatalf("dry-run rc=%d", rc)
	}
	assertCLINoCanary(t, "dry-run", all)
	plan := m["plan"].(map[string]any)
	if plan["airports"] != float64(2) || plan["self_nodes"] != float64(1) || plan["personal_ref"] != true {
		t.Fatalf("plan %v", plan)
	}
	if r := toStrings(m["retained_in_v3"]); strings.Join(r, ",") != "controller_bind,controller_secret,proxy_bind" {
		t.Fatalf("retained %v", r)
	}
	if _, err := os.Lstat(c.etc); !os.IsNotExist(err) {
		t.Fatal("dry-run wrote files")
	}
}

func TestCLIIntentImportV3WritesAndRefusesOverwrite(t *testing.T) {
	c := newCLICfg(t)
	os.WriteFile(c.sec, []byte(v3Secrets()), 0o600)
	m, all, rc := c.run("intent", "import-v3")
	if rc != 0 || m["ok"] != true || m["revision"] != float64(1) {
		t.Fatalf("import rc=%d code=%v", rc, m["code"])
	}
	assertCLINoCanary(t, "import", all)
	for _, f := range []string{"intent.json", "secrets.yaml"} {
		fi, err := os.Lstat(filepath.Join(c.etc, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	intentRaw, _ := os.ReadFile(filepath.Join(c.etc, "intent.json"))
	assertCLINoCanary(t, "intent.json", string(intentRaw))
	m, _, rc = c.run("intent", "import-v3")
	if rc != 1 || m["code"] != "E_CONFLICT" {
		t.Fatalf("second import must refuse: rc=%d %v", rc, m["code"])
	}
	m, all, rc = c.run("intent", "show")
	if rc != 0 || m["valid"] != true || m["revision"] != float64(1) {
		t.Fatalf("show rc=%d", rc)
	}
	assertCLINoCanary(t, "show", all)
	m, all, rc = c.run("secret", "list")
	if rc != 0 || len(m["secrets"].([]any)) != 4 {
		t.Fatalf("secret list rc=%d", rc)
	}
	assertCLINoCanary(t, "secret list", all)
	if _, _, rc = c.run("intent", "validate"); rc != 0 {
		t.Fatal("validate of the imported intent failed")
	}
}

func TestCLIIntentImportV3MissingOrInvalidV3Rejected(t *testing.T) {
	c := newCLICfg(t)
	if _, _, rc := c.run("intent", "import-v3"); rc != 1 {
		t.Fatal("missing v3 file must fail")
	}
	os.WriteFile(c.sec, []byte("unknown_top: 1\n"), 0o600)
	if _, _, rc := c.run("intent", "import-v3", "--dry-run"); rc != 1 {
		t.Fatal("invalid v3 file must fail")
	}
	os.WriteFile(c.sec, []byte(`subscriptions:`+"\n"+`  primary: "http://CANARY.example.invalid/"`+"\n"), 0o600)
	m, all, rc := c.run("intent", "import-v3")
	if rc != 1 || len(m["errors"].([]any)) == 0 {
		t.Fatalf("bad subscription must fail: rc=%d", rc)
	}
	assertCLINoCanary(t, "bad import", all)
	if _, err := os.Lstat(c.etc); !os.IsNotExist(err) {
		t.Fatal("failed import wrote files")
	}
}

func TestCLIIntentValidateFileZeroWriteAndInvalidRejected(t *testing.T) {
	c := newCLICfg(t)
	f := filepath.Join(t.TempDir(), "i.json")
	os.WriteFile(f, []byte(`{"airports":[{"id":"a","role":"standard","priority":1,"subscription_ref":"absent"}],"x":"CANARY"}`), 0o600)
	m, all, rc := c.run("intent", "validate", "--file", f)
	if rc != 1 || m["valid"] != false || len(m["errors"].([]any)) != 2 {
		t.Fatalf("validate rc=%d %v", rc, m["errors"])
	}
	assertCLINoCanary(t, "validate", all)
	os.WriteFile(f, []byte(`{"airports":[{"id":"a","role":"standard","priority":1,"subscription_ref":"absent"}]}`), 0o600)
	if _, _, rc := c.run("intent", "validate", "--file", f); rc != 1 {
		t.Fatal("missing ref must fail")
	}
	if _, _, rc := c.run("intent", "validate", "--file", filepath.Join(t.TempDir(), "absent")); rc != 1 {
		t.Fatal("missing file must fail")
	}
	if _, _, rc := c.run("intent", "validate", "--bogus"); rc != 1 {
		t.Fatal("unknown flag must fail")
	}
	if _, err := os.Lstat(c.etc); !os.IsNotExist(err) {
		t.Fatal("validate wrote files")
	}
}

func TestCLIIntentUnknownSubcommandRejected(t *testing.T) {
	c := newCLICfg(t)
	for _, args := range [][]string{{"intent"}, {"intent", "edit"}, {"secret"}, {"secret", "show"}, {"intent", "show", "x"}} {
		if _, out, rc := c.run(args...); rc != 1 || !strings.Contains(out, "用法") {
			t.Errorf("%v: rc=%d", args, rc)
		}
	}
}

func TestCLIIntentShowAbsentEtc(t *testing.T) {
	c := newCLICfg(t)
	m, _, rc := c.run("intent", "show")
	if rc != 0 || m["present"] != false {
		t.Fatalf("show absent rc=%d", rc)
	}
	if _, err := os.Lstat(c.etc); !os.IsNotExist(err) {
		t.Fatal("show created files")
	}
}
