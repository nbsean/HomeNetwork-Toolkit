package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// arch_test.go statically enforces the architecture contract: no forbidden
// imports, os/exec confined to internal/platform, all stdout/stderr I/O
// confined to internal/surface, the 12-package internal dependency graph
// (blueprint §1.2) and the file-level rpcd boundary inside internal/surface
// (ruling C2-1).

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from cwd")
		}
		dir = parent
	}
}

type srcFile struct {
	pkgPath string // relative slash path of the package directory
	path    string // absolute file path
	file    *ast.File
	fset    *token.FileSet
}

func collect(t *testing.T) []srcFile {
	t.Helper()
	root := moduleRoot(t)
	var files []srcFile
	var walkErr error
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			walkErr = err
			return nil
		}
		if info.IsDir() {
			if info.Name() == ".git" || info.Name() == "vendor" || info.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			walkErr = err
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		pkgDir := filepath.ToSlash(filepath.Dir(rel))
		files = append(files, srcFile{pkgPath: pkgDir, path: rel, file: f, fset: fset})
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk: %v", walkErr)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files
}

func isStdlib(imp string) bool {
	return !strings.Contains(imp, ".")
}

func TestForbiddenImports(t *testing.T) {
	forbidden := map[string]bool{
		"net/http":    true,
		"crypto/tls":  true,
		"unsafe":      true,
		"net":         true,
		"plugin":      true,
		"runtime/cgo": true,
		// reflect would let code read struct fields positionally and slip
		// past the selector-based I/O confinement check (T-C, G3 P1-1).
		"reflect": true,
		// v4: certificates are only checked by PEM block type (T-C, V2-1).
		"crypto/x509": true,
	}
	// Only the read-only runtime-policy YAML library is allowed; nothing else
	// may become a third-party dependency (T-C, user-authorized).
	allowedThirdParty := map[string]bool{
		"go.yaml.in/yaml/v3": true,
		"gopkg.in/yaml.v3":   true,
	}
	mod := "github.com/nbsean/HomeNetwork-Toolkit"
	for _, sf := range collect(t) {
		for _, imp := range sf.file.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Errorf("%s: cgo is forbidden", sf.path)
			}
			if forbidden[p] && !routeBExempt(sf.pkgPath, p) {
				t.Errorf("%s: forbidden import %q", sf.path, p)
			}
			if p == "syscall" && sf.pkgPath != "internal/platform" {
				t.Errorf("%s: syscall is only allowed in internal/platform (T-C, user-authorized)", sf.path)
			}
			if !isStdlib(p) && !strings.HasPrefix(p, mod) && !allowedThirdParty[p] {
				t.Errorf("%s: third-party dependency %q (only go.yaml.in/yaml/v3 or gopkg.in/yaml.v3 is allowed)", sf.path, p)
			}
		}
	}
}

// routeBPkgs are the only packages allowed HTTP / socket imports (v1.4 B4,
// Route B `homenet-serve`, a separate binary that is never part of a router
// package). TestRouteBIsolated proves the router binary never reaches them.
var routeBPkgs = map[string]bool{"internal/serve": true, "cmd/homenet-serve": true}

func routeBExempt(pkgDir, imp string) bool {
	return routeBPkgs[pkgDir] && (imp == "net/http" || imp == "net")
}

// TestRouteBIsolated: no package outside routeBPkgs imports a routeBPkgs
// package (so ./cmd/homenet and everything it reaches stay HTTP-free), and
// the exemption is exactly two imports in exactly two directories.
func TestRouteBIsolated(t *testing.T) {
	mod := "github.com/nbsean/HomeNetwork-Toolkit/"
	for _, sf := range collect(t) {
		if routeBPkgs[sf.pkgPath] {
			continue
		}
		for _, imp := range sf.file.Imports {
			p := strings.TrimPrefix(strings.Trim(imp.Path.Value, `"`), mod)
			if routeBPkgs[p] {
				t.Errorf("%s imports Route B package %q (the router binary must stay HTTP-free)", sf.path, p)
			}
		}
	}
	// transitive: the import closure of cmd/homenet (module-internal edges)
	edges := map[string]map[string]bool{}
	for _, sf := range collect(t) {
		if edges[sf.pkgPath] == nil {
			edges[sf.pkgPath] = map[string]bool{}
		}
		for _, imp := range sf.file.Imports {
			if p := strings.Trim(imp.Path.Value, `"`); strings.HasPrefix(p, mod) {
				edges[sf.pkgPath][strings.TrimPrefix(p, mod)] = true
			}
		}
	}
	reach := func(g map[string]map[string]bool, from string) map[string]bool {
		seen := map[string]bool{from: true}
		stack := []string{from}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for d := range g[n] {
				if !seen[d] {
					seen[d] = true
					stack = append(stack, d)
				}
			}
		}
		return seen
	}
	closure := reach(edges, "cmd/homenet")
	if !closure["internal/surface"] || len(closure) < 10 {
		t.Fatalf("closure walk found too little: %v", closure)
	}
	for p := range routeBPkgs {
		if closure[p] {
			t.Errorf("router binary closure reaches Route B package %s", p)
		}
	}
	// planted: an edge internal/nezha -> internal/serve would be caught
	planted := map[string]map[string]bool{}
	for k, v := range edges {
		planted[k] = map[string]bool{}
		for d := range v {
			planted[k][d] = true
		}
	}
	planted["internal/nezha"]["internal/serve"] = true
	if !reach(planted, "cmd/homenet")["internal/serve"] {
		t.Fatal("planted edge not detected by the closure walk")
	}
	for _, c := range []struct {
		dir, imp string
		want     bool
	}{
		{"internal/serve", "net/http", true}, {"cmd/homenet-serve", "net", true},
		{"internal/serve", "crypto/tls", false}, {"internal/serve", "unsafe", false}, {"internal/serve", "reflect", false},
		{"internal/surface", "net/http", false}, {"cmd/homenet", "net", false}, {"internal/serve/x", "net/http", false},
	} {
		if routeBExempt(c.dir, c.imp) != c.want {
			t.Errorf("routeBExempt(%q, %q) != %v", c.dir, c.imp, c.want)
		}
	}
}

// TestSingleYAMLModule enforces the exact dependency whitelist: at most one
// external module and it must be one of the two approved YAML modules.
func TestSingleYAMLModule(t *testing.T) {
	root := moduleRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	allowed := map[string]bool{
		"go.yaml.in/yaml/v3": true,
		"gopkg.in/yaml.v3":   true,
	}
	re := regexp.MustCompile(`(?m)^\s*(?:require\s+)?([a-zA-Z0-9.\-/]+\.[a-zA-Z0-9.\-/]+)\s+v[0-9]`)
	var external []string
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		if allowed[m[1]] {
			external = append(external, m[1])
		}
	}
	if len(external) > 1 {
		t.Fatalf("go.mod has %d external modules (%v); only one YAML module is allowed", len(external), external)
	}
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "require ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(trimmed, "require "))
		if len(fields) >= 2 && strings.Contains(fields[0], ".") && !allowed[fields[0]] {
			t.Fatalf("go.mod requires unapproved external module %q", fields[0])
		}
	}
}

func TestExecConfinedToPlatform(t *testing.T) {
	for _, sf := range collect(t) {
		importsExec := false
		for _, imp := range sf.file.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "os/exec" {
				importsExec = true
			}
		}
		if importsExec && sf.pkgPath != "internal/platform" && !routeBPkgs[sf.pkgPath] { // v1.4 B4: Route B execs the router binary
			t.Errorf("%s: os/exec must only be used in internal/platform", sf.path)
		}
	}
}

func TestIOConfinedToSurface(t *testing.T) {
	for _, sf := range collect(t) {
		bad := false
		var why string
		ast.Inspect(sf.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "Stdout" || x.Sel.Name == "Stderr" {
					bad, why = true, "os.Stdout/os.Stderr"
					return false
				}
			case *ast.CallExpr:
				if se, ok := x.Fun.(*ast.SelectorExpr); ok {
					if id, ok := se.X.(*ast.Ident); ok && id.Name == "log" {
						bad, why = true, "log package"
						return false
					}
				}
			}
			return true
		})
		if bad && sf.pkgPath != "internal/surface" && sf.path != filepath.FromSlash("cmd/homenet-access/main.go") && !routeBPkgs[sf.pkgPath] { // v1.4 B4: Route B is its own binary
			t.Errorf("%s: %s I/O must only be used in internal/surface", sf.path, why)
		}
		// fmt.Print* calls also count as stdout/stderr I/O.
		ast.Inspect(sf.file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if se, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := se.X.(*ast.Ident); ok && id.Name == "fmt" {
						name := se.Sel.Name
						// Print*/Fprint* write to a stream (I/O); Sprint* only formats.
						if strings.HasPrefix(name, "Print") || strings.HasPrefix(name, "Fprint") {
							if sf.pkgPath != "internal/surface" && sf.path != filepath.FromSlash("cmd/homenet-access/main.go") && !routeBPkgs[sf.pkgPath] {
								t.Errorf("%s: fmt.%s I/O must only be used in internal/surface", sf.path, name)
							}
						}
					}
				}
			}
			return true
		})
	}
}

const modPath = "github.com/nbsean/HomeNetwork-Toolkit"

// internalDeps is the §1.2 / ruling C2-1 dependency graph: each
// internal package listed here (the 7 v3 core packages plus the v4 domain
// packages) may import only the listed internal packages. Anything else
// (reverse, same-level, unknown) fails.
var internalDeps = map[string][]string{
	"surface": {"task", "txn", "runtime", "policy", "platform", "redact", "intent", "vault", "compiler", "inbound", "nezha"}, // T-C V2-2: + compiler  // T-C V2-3: + inbound  // T-C V2-4: + nezha
	// v4 domain packages (T-C, V2-1): one-way, never back into the v3 core.
	"intent":       {"vault", "platform", "redact", "accesspolicy"},
	"accesspolicy": {}, // Address boundaries shared with the optional adapter.
	"vault":        {"policy", "platform", "redact"},
	"compiler":     {"intent", "vault", "policy", "platform", "redact", "inbound"},             // T-C V2-2  // T-C V2-3: + inbound
	"txn":          {"runtime", "policy", "platform", "redact", "compiler", "intent", "vault"}, // T-C V2-2: + compiler, intent, vault
	"runtime":      {"policy", "platform", "redact", "intent", "compiler", "inbound", "nezha"}, // T-C V2-2: + intent, compiler  // T-C V2-3: + inbound  // T-C V2-4: + nezha
	"inbound":      {"intent", "vault", "platform", "redact", "accesspolicy"},                  // T-C V2-3
	"nezha":        {"intent", "vault", "platform", "redact"},                                  // T-C V2-4: never txn
	"policy":       {"platform", "redact"},
	"task":         {"platform", "redact"},
	"redact":       {},
	"platform":     {},
	"serve":        {}, // v1.4 B4 Route B: HTTP front end, no internal deps (forwards to the router binary by exec)
}

// internalImports returns the internal package names (e.g. "txn") a file
// imports.
func internalImports(sf srcFile) []string {
	var out []string
	for _, imp := range sf.file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if strings.HasPrefix(p, modPath+"/internal/") {
			out = append(out, strings.TrimPrefix(p, modPath+"/internal/"))
		}
	}
	return out
}

// TestInternalDependencyGraph enforces the full 7-package graph (T-C,
// replaces the package-wide half of TestRpcdPathDoesNotDependOnTxnOrTask:
// runtime -> txn/task stays forbidden, now as part of the whitelist).
func TestInternalDependencyGraph(t *testing.T) {
	for _, sf := range collect(t) {
		switch {
		case sf.pkgPath == "cmd/homenet":
			for _, dep := range internalImports(sf) {
				if dep != "surface" {
					t.Errorf("%s: cmd/homenet may only import internal/surface, got internal/%s", sf.path, dep)
				}
			}
		case sf.pkgPath == "cmd/homenet-access":
			for _, dep := range internalImports(sf) {
				if dep != "platform" && dep != "policy" && dep != "accesspolicy" {
					t.Errorf("%s: optional access helper cannot depend on internal/%s", sf.path, dep)
				}
			}
		case sf.pkgPath == "cmd/homenet-serve": // v1.4 B4: Route B binary
			for _, dep := range internalImports(sf) {
				if dep != "serve" && dep != "platform" {
					t.Errorf("%s: cmd/homenet-serve may only import internal/serve and internal/platform, got internal/%s", sf.path, dep)
				}
			}
		case strings.HasPrefix(sf.pkgPath, "internal/"):
			pkg := strings.TrimPrefix(sf.pkgPath, "internal/")
			allowed, known := internalDeps[pkg]
			if !known {
				t.Errorf("%s: unknown internal package %q (exactly %d are allowed)", sf.path, pkg, len(internalDeps))
				continue
			}
			for _, dep := range internalImports(sf) {
				if !contains(allowed, dep) {
					t.Errorf("%s: internal/%s must not import internal/%s (allowed: %v)", sf.path, pkg, dep, allowed)
				}
			}
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// surface file classes (ruling C2-1). Every non-test file in internal/surface
// must belong to exactly one class; forbid lists the internal packages the
// class may not import.
type surfaceClass struct {
	name   string
	forbid []string
}

var (
	classDispatch = surfaceClass{"dispatch+shared rpcd envelope", []string{"txn", "task"}}
	classRpcdRO   = surfaceClass{"read-only rpcd (status/audit/snapshots)", []string{"txn", "task"}}
	classRpcdTask = surfaceClass{"rpcd task entry (task_start_*/task_status)", []string{"txn"}}
	classTaskRun  = surfaceClass{"__task-run runner", nil}
	classCLI      = surfaceClass{"native CLI", nil}
	// v4 configuration rpcd files (T-C, V2-1): no txn, no task; this class
	// includes rpcd_cfg_inbound*.go (T-C V2-3) and rpcd_cfg_nezha*.go
	// (T-C V2-4).
	classRpcdCfg = surfaceClass{"v4 configuration rpcd (intent_*/secret_*)", []string{"txn", "task"}}
	// taskrun_nezha_* runner files (T-C, V2-1; first used T-C V2-4): no txn.
	classTaskRunNezha = surfaceClass{"__task-run nezha runner", []string{"txn"}}
)

// classifySurfaceFile is the naming convention:
//
//	surface.go         Main dispatch + shared rpcd envelope (rpcd process)
//	rpcd_ro_*.go       read-only rpcd methods             no txn, no task
//	rpcd_task_*.go     task_start_* / task_status entry   no txn
//	taskrun_*.go       __task-run process (business closures may use txn)
//	cli_*.go           native CLI (may use txn)
//
// ok=false means the file is unclassified, which the arch test rejects.
func classifySurfaceFile(base string) (surfaceClass, bool) {
	switch {
	case base == "surface.go":
		return classDispatch, true
	case strings.HasPrefix(base, "rpcd_ro_"):
		return classRpcdRO, true
	case strings.HasPrefix(base, "rpcd_task_"):
		return classRpcdTask, true
	case strings.HasPrefix(base, "rpcd_cfg_"):
		return classRpcdCfg, true
	case strings.HasPrefix(base, "taskrun_nezha_"):
		return classTaskRunNezha, true
	case strings.HasPrefix(base, "taskrun_"):
		return classTaskRun, true
	case strings.HasPrefix(base, "cli_"):
		return classCLI, true
	}
	return surfaceClass{}, false
}

// TestSurfaceFileBoundaries is the file-level replacement (T-C, ruling C2-1)
// for TestRpcdPathDoesNotDependOnTxnOrTask: read-only rpcd files import
// neither txn nor task, task rpcd entry files do not import txn, and only
// __task-run and native CLI files may import txn. Unclassified surface files
// fail.
func TestSurfaceFileBoundaries(t *testing.T) {
	seen := 0
	for _, sf := range collect(t) {
		if sf.pkgPath != "internal/surface" {
			continue
		}
		seen++
		base := filepath.Base(sf.path)
		cls, ok := classifySurfaceFile(base)
		if !ok {
			t.Errorf("%s: unclassified surface file; rename it to one of surface.go, engine.go, rpcd_ro_*, rpcd_task_*, taskrun_*, cli_*", sf.path)
			continue
		}
		for _, dep := range internalImports(sf) {
			if contains(cls.forbid, dep) {
				t.Errorf("%s (%s): must not import internal/%s", sf.path, cls.name, dep)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no internal/surface files found")
	}
}

// TestSurfaceRpcdFilesDoNotCallTxnSide closes the indirect path the import
// check cannot see: rpcd files (read-only and task entry) must not reference
// any top-level identifier declared in a __task-run or CLI file, so the rpcd
// code path cannot reach txn through a same-package helper. Only the
// surface.go dispatcher may name the __task-run / CLI entry points.
func TestSurfaceRpcdFilesDoNotCallTxnSide(t *testing.T) {
	txnSide := map[string]string{}
	var rpcdFiles []srcFile
	for _, sf := range collect(t) {
		if sf.pkgPath != "internal/surface" {
			continue
		}
		cls, _ := classifySurfaceFile(filepath.Base(sf.path))
		switch cls.name {
		case classTaskRun.name, classCLI.name:
			for _, d := range sf.file.Decls {
				for _, n := range declNames(d) {
					txnSide[n] = sf.path
				}
			}
		case classRpcdRO.name, classRpcdTask.name, classRpcdCfg.name:
			rpcdFiles = append(rpcdFiles, sf)
		}
	}
	for _, sf := range rpcdFiles {
		ast.Inspect(sf.file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if from, hit := txnSide[id.Name]; hit {
					t.Errorf("%s: rpcd file references %q declared in txn-side file %s", sf.path, id.Name, from)
				}
			}
			return true
		})
	}
}

// TestSurfaceTxnSideMethodsOnLocalTypes closes the method-set gap of
// TestSurfaceRpcdFilesDoNotCallTxnSide (T-C, G3 S3-0): declNames skips
// methods, so a taskrun_*/cli_* file could add a method to a type declared
// in an rpcd/shared file and rpcd code could call it by selector without
// naming any txn-side identifier. Rule chosen: a taskrun_*/cli_* file may
// only declare methods on types declared in that same file. Every
// txn-side method then hangs off a txn-side type whose name rpcd files are
// already forbidden to reference. (Collecting method names instead would
// match by bare name and flag unrelated common selectors such as Close or
// Run in rpcd files, so it is the weaker, noisier option.)
func TestSurfaceTxnSideMethodsOnLocalTypes(t *testing.T) {
	for _, sf := range collect(t) {
		if sf.pkgPath != "internal/surface" {
			continue
		}
		cls, _ := classifySurfaceFile(filepath.Base(sf.path))
		if cls.name != classTaskRun.name && cls.name != classCLI.name {
			continue
		}
		local := map[string]bool{}
		for _, d := range sf.file.Decls {
			if gd, ok := d.(*ast.GenDecl); ok {
				for _, s := range gd.Specs {
					if ts, ok := s.(*ast.TypeSpec); ok {
						local[ts.Name.Name] = true
					}
				}
			}
		}
		for _, d := range sf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) == 0 {
				continue
			}
			if name := recvTypeName(fd.Recv.List[0].Type); !local[name] {
				t.Errorf("%s: method %s is declared on type %q that is not declared in this file", sf.path, fd.Name.Name, name)
			}
		}
	}
}

// TestNoSignalResetOrStop: no production code may undo a signal.Notify
// registration (docs/known-issues/tx-recovery-signal-race.md; G3 S3-2):
// signal.Reset and signal.Stop are forbidden everywhere.
func TestNoSignalResetOrStop(t *testing.T) {
	for _, sf := range collect(t) {
		ast.Inspect(sf.file, func(n ast.Node) bool {
			se, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := se.X.(*ast.Ident); ok && id.Name == "signal" && (se.Sel.Name == "Reset" || se.Sel.Name == "Stop") {
				t.Errorf("%s: signal.%s is forbidden (the tx owner keeps Notify installed until exit)", sf.path, se.Sel.Name)
			}
			return true
		})
	}
}

// recvTypeName strips pointer and type-parameter syntax from a receiver.
func recvTypeName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
}

func declNames(d ast.Decl) []string {
	var out []string
	switch x := d.(type) {
	case *ast.FuncDecl:
		if x.Recv == nil {
			out = append(out, x.Name.Name)
		}
	case *ast.GenDecl:
		for _, s := range x.Specs {
			switch sp := s.(type) {
			case *ast.TypeSpec:
				out = append(out, sp.Name.Name)
			case *ast.ValueSpec:
				for _, n := range sp.Names {
					out = append(out, n.Name)
				}
			}
		}
	}
	return out
}

// TestMainLineBudget guards cmd/homenet/main.go's ≤15-line budget.
func TestMainLineBudget(t *testing.T) {
	root := moduleRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "cmd", "homenet", "main.go"))
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > 15 {
		t.Errorf("cmd/homenet/main.go has %d lines (budget ≤15)", len(lines))
	}
	if !strings.Contains(string(b), "surface.Main(os.Args)") {
		t.Error("main.go must call surface.Main(os.Args)")
	}
}

// Fault-injection seams (blueprint part 2 C4-a #3, T-C). The only seam
// declarations live in internal/policy/faults.go and internal/txn/faults.go.
var seamFiles = map[string]string{
	"internal/policy/faults.go": "internal/policy",
	"internal/txn/faults.go":    "internal/txn",
}

// seamBindings: the production value of a seam must be a plain selector on
// one of these packages (os.*, (*os.File).*, platform.*; txn may also bind
// the policy function it wraps).
var seamBindings = map[string][]string{
	"internal/policy": {"os", "platform"},
	"internal/txn":    {"os", "platform", "policy"},
}

// seamTarget returns the package identifier of a seam initialiser such as
// os.Rename or (*os.File).Sync; "" when the expression is anything else.
func seamTarget(e ast.Expr) string {
	se, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	x := se.X
	if p, ok := x.(*ast.ParenExpr); ok {
		x = p.X
	}
	if st, ok := x.(*ast.StarExpr); ok {
		x = st.X
	}
	if inner, ok := x.(*ast.SelectorExpr); ok {
		x = inner.X
	}
	if id, ok := x.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// collectSeams parses the seam files and checks each declaration: var only,
// unexported, one initialiser per name, bound to an allowed selector.
func collectSeams(t *testing.T) map[string]map[string]bool {
	t.Helper()
	root := moduleRoot(t)
	seams := map[string]map[string]bool{}
	for rel, pkg := range seamFiles {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(rel)), nil, 0)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("parse %s: %v", rel, err)
		}
		seams[pkg] = map[string]bool{}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if ok && gd.Tok == token.IMPORT {
				continue
			}
			if !ok || gd.Tok != token.VAR {
				t.Errorf("%s: only var declarations are allowed in a seam file", rel)
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				if len(vs.Values) != len(vs.Names) || vs.Type != nil {
					t.Errorf("%s: every seam must be initialised in its declaration without an explicit type", rel)
				}
				for i, n := range vs.Names {
					if ast.IsExported(n.Name) {
						t.Errorf("%s: seam %s must be unexported", rel, n.Name)
					}
					if i < len(vs.Values) && !contains(seamBindings[pkg], seamTarget(vs.Values[i])) {
						t.Errorf("%s: seam %s must bind directly to one of %v", rel, n.Name, seamBindings[pkg])
					}
					seams[pkg][n.Name] = true
				}
			}
		}
	}
	if len(seams["internal/policy"]) == 0 {
		t.Fatal("internal/policy/faults.go declares no seams")
	}
	return seams
}

// TestFaultSeamsDeclaredOnlyAndNeverReassigned: no non-test file may assign,
// increment or take the address of a seam, and no package-level variable
// outside the seam files may bind an os/platform function (which would be an
// undeclared seam).
func TestFaultSeamsDeclaredOnlyAndNeverReassigned(t *testing.T) {
	seams := collectSeams(t)
	for _, sf := range collect(t) {
		names := seams[sf.pkgPath]
		if _, isSeamFile := seamFiles[filepath.ToSlash(sf.path)]; !isSeamFile && seamBindings[sf.pkgPath] != nil {
			for _, d := range sf.file.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					continue
				}
				for _, s := range gd.Specs {
					for _, v := range s.(*ast.ValueSpec).Values {
						if tgt := seamTarget(v); tgt == "os" || tgt == "platform" {
							t.Errorf("%s: package-level function binding outside faults.go (declare seams only there)", sf.path)
						}
					}
				}
			}
		}
		if len(names) == 0 {
			continue
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok && names[id.Name] {
						t.Errorf("%s: production code must not reassign seam %s", sf.path, id.Name)
					}
				}
			case *ast.IncDecStmt:
				if id, ok := x.X.(*ast.Ident); ok && names[id.Name] {
					t.Errorf("%s: production code must not modify seam %s", sf.path, id.Name)
				}
			case *ast.UnaryExpr:
				if id, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && names[id.Name] {
					t.Errorf("%s: production code must not take the address of seam %s", sf.path, id.Name)
				}
			}
			return true
		})
	}
}

// TestFaultSeamTestsRestoreAndStaySerial: a _test.go file that replaces a
// seam must register t.Cleanup and must never call t.Parallel.
func TestFaultSeamTestsRestoreAndStaySerial(t *testing.T) {
	seams := collectSeams(t)
	root := moduleRoot(t)
	for pkg, names := range seams {
		matches, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pkg), "*_test.go"))
		for _, path := range matches {
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			assigns, cleanup, parallel := false, false, false
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && names[id.Name] {
							assigns = true
						}
					}
				case *ast.SelectorExpr:
					cleanup = cleanup || x.Sel.Name == "Cleanup"
					parallel = parallel || x.Sel.Name == "Parallel"
				}
				return true
			})
			if assigns && !cleanup {
				t.Errorf("%s: replaces a fault seam without t.Cleanup", path)
			}
			if assigns && parallel {
				t.Errorf("%s: replaces a fault seam and calls t.Parallel", path)
			}
		}
	}
}

// TestYAMLParseBoundedEntry guards the approved yaml/v3 policy: every parse
// must go through the bounded entry point in internal/policy/runtime.go
// (4 MiB + 64-alias fail-closed for runtime configs; the only other allowed
// ceiling is the Ruby reference's 10 MiB for auxiliary provider files).
func TestYAMLParseBoundedEntry(t *testing.T) {
	for _, sf := range collect(t) {
		ast.Inspect(sf.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			se, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := se.X.(*ast.Ident)
			if !ok || id.Name != "yaml" {
				return true
			}
			if se.Sel.Name != "Unmarshal" && se.Sel.Name != "NewDecoder" {
				return true
			}
			if !strings.HasSuffix(filepath.ToSlash(sf.path), "internal/policy/runtime.go") {
				t.Errorf("%s: yaml.%s must only appear in internal/policy/runtime.go (bounded entry)", sf.path, se.Sel.Name)
			}
			return true
		})
	}
}
