// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"os"
	"testing"
)

func TestPendingPolicyBoundaries(t *testing.T) {
	was, tmp := active, ram
	t.Cleanup(func() { active, ram = was, tmp })
	active, ram = t.TempDir()+"/access.json", t.TempDir()
	beginChange(false)
	if !dirty() || !exists(active+".pending") || exists(active) {
		t.Fatal("first activation lost its boot marker or published before commit")
	}
	unmark()
	save(active, "{}")
	beginChange(false)
	if !dirty() || !exists(ram+"/pending") || exists(active+".pending") {
		t.Fatal("ordinary edit should only mark RAM")
	}
	beginChange(true)
	if !exists(active + ".pending") {
		t.Fatal("final withdrawal must survive loss of RAM")
	}
	unmark()
	unmark()
	if b, e := os.ReadFile(active); e != nil || string(b) != "{}" || dirty() {
		t.Fatal("cleanup changed the last committed policy")
	}
	if e := os.Symlink(active, ram+"/pending"); e != nil {
		t.Fatal(e)
	}
	if attempt(func() { beginChange(false) }) == nil {
		t.Fatal("unsafe marker path accepted")
	}
}
