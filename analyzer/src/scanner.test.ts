import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { computeSourceHash, scanSourceFiles } from "./scanner.js";
import type { SourceFile } from "./types.js";

describe("RealmGuard Analyzer", () => {
  it("gives 100 PASS for a clean realm with cur.Previous(), bounded iteration, Render, and tests", () => {
    const cleanFiles: SourceFile[] = [
      { name: "gnomod.toml", content: 'module = "gno.land/r/demo/clean"\ngno = "0.9"\n' },
      {
        name: "clean.gno",
        content: `package clean
import "gno.land/p/nt/avl/v0"

var tree = avl.NewTree()
var owner address

func SetOwner(cur realm, next address) {
	if cur.Previous().Address() != owner {
		panic("unauthorized")
	}
	owner = next
}

func Render(path string) string {
	count := 0
	tree.Iterate("", "", func(k string, v any) bool {
		count++
		return count >= 20
	})
	return "ok"
}
`,
      },
      { name: "clean_test.gno", content: "package clean\nimport \"testing\"\nfunc TestOk(t *testing.T) {}\n" },
    ];

    const res = scanSourceFiles("gno.land/r/demo/clean", cleanFiles);
    assert.equal(res.score, 100);
    assert.equal(res.status, "PASS");
    assert.equal(res.findings.length, 0);
    assert.equal(res.sourceHash.length, 64);
  });

  it("flags critical missing auth, unbounded iterate, missing Render, and missing tests", () => {
    const riskyFiles: SourceFile[] = [
      {
        name: "risky.gno",
        content: `package risky
func WithdrawFunds(amount int) {
	_ = doSomething()
}

func ListAll() {
	tree.Iterate("", "", func(k string, v any) bool {
		println(k)
		return false
	})
}
`,
      },
    ];

    const res = scanSourceFiles("gno.land/r/demo/risky", riskyFiles);
    assert.equal(res.status, "FAIL");
    assert.ok(res.counts.critical >= 1);
    assert.ok(res.counts.high >= 1);
    assert.ok(res.findings.some((f) => f.ruleId === "RG001"));
    assert.ok(res.findings.some((f) => f.ruleId === "RG002"));
    assert.ok(res.findings.some((f) => f.ruleId === "RG004"));
    assert.ok(res.findings.some((f) => f.ruleId === "RG005"));
  });

  it("computes deterministic SHA-256 regardless of file order or CRLF", () => {
    const a: SourceFile[] = [
      { name: "b.gno", content: "package b\r\n" },
      { name: "a.gno", content: "package a\r\n" },
    ];
    const b: SourceFile[] = [
      { name: "a.gno", content: "package a\n" },
      { name: "b.gno", content: "package b\n" },
    ];
    assert.equal(computeSourceHash(a), computeSourceHash(b));
  });
});
