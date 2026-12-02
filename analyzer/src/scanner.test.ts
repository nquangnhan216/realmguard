import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { toSarif } from "./sarif.js";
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
    assert.ok(res.findings.some((f) => f.ruleId === "RG001" && f.fixPatch));
    assert.ok(res.findings.some((f) => f.ruleId === "RG002"));
    assert.ok(res.findings.some((f) => f.ruleId === "RG004"));
    assert.ok(res.findings.some((f) => f.ruleId === "RG005"));
  });

  it("detects RG007 OriginCaller phishing, RG008 persisted banker, RG009 Render panic, and RG010 CEI", () => {
    const files: SourceFile[] = [
      { name: "gnomod.toml", content: 'module = "gno.land/r/demo/adv"\ngno = "0.9"\n' },
      { name: "adv_test.gno", content: "package adv\n" },
      {
        name: "adv.gno",
        content: `package adv
var savedBanker = banker.NewBanker(banker.BankerTypeRealmSend)
var paid bool

func Claim(cur realm) {
	caller := runtime.OriginCaller()
	_ = caller
	ext.Pay(cross(cur), 100)
	paid = true
}

func Render(path string) string {
	if path == "" {
		panic("bad path")
	}
	return "ok"
}
`,
      },
    ];

    const res = scanSourceFiles("gno.land/r/demo/adv", files);
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has("RG007"));
    assert.ok(rules.has("RG008"));
    assert.ok(rules.has("RG009"));
    assert.ok(rules.has("RG010"));

    const sarif = toSarif(res);
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length >= 4);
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
