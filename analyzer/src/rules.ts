import type { Finding, SourceFile } from "./types.js";

function getLineNumber(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function getLineText(content: string, line: number): string {
  const lines = content.split("\n");
  return (lines[line - 1] ?? "").trim();
}

function isGnoCodeFile(name: string): boolean {
  return name.endsWith(".gno") && !name.endsWith("_test.gno");
}

/**
 * RG001: Checks exported crossing functions for proper `cur realm` / authorization patterns
 * and flags deprecated `std` realm caller imports.
 */
function checkInterrealmSafety(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const adminNameRe = /^func\s+(Set|Update|Admin|Withdraw|Transfer|Mint|Burn|Delete|Remove|Pause|Owner)[A-Za-z0-9_]*\s*\(([^)]*)\)/gm;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;

    const stdPrevRe = /std\.(PreviousRealm|OriginCaller|GetOrigCaller)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = stdPrevRe.exec(file.content)) !== null) {
      const line = getLineNumber(file.content, m.index);
      findings.push({
        ruleId: "RG001",
        severity: "high",
        title: "Deprecated std realm caller API",
        file: file.name,
        line,
        snippet: getLineText(file.content, line),
        recommendation:
          "Use `cur realm` parameter with `cur.Previous().Address()` (Gno 0.9+) instead of legacy `std.PreviousRealm()` / `std.GetOrigCaller()`.",
        fixPatch: `- caller := ${m[0]})\n+ caller := cur.Previous().Address()`,
      });
    }

    while ((m = adminNameRe.exec(file.content)) !== null) {
      const params = m[2] ?? "";
      const line = getLineNumber(file.content, m.index);
      const bodyWindow = file.content.slice(m.index, m.index + 800);

      if (!params.includes("realm")) {
        findings.push({
          ruleId: "RG001",
          severity: "critical",
          title: "State-mutating exported function missing `cur realm` parameter",
          file: file.name,
          line,
          snippet: getLineText(file.content, line),
          recommendation:
            "Add `cur realm` as the first parameter and verify `cur.Previous().Address()` for authorization.",
          fixPatch: `+ func ${m[1]}...(cur realm, ...) {\n+   if cur.Previous().Address() != owner { panic("unauthorized") }`,
          regressionTest: `func TestUnauthorizedCallerRejected(cur realm, t *testing.T) {\n\t// Invoke with non-owner realm and assert panic\n}`,
        });
      } else if (
        !bodyWindow.includes(".Previous()") &&
        !bodyWindow.includes("runtime.") &&
        !bodyWindow.includes("AssertOrigin") &&
        !bodyWindow.includes("onlyOwner") &&
        !bodyWindow.includes("isAuthorized")
      ) {
        findings.push({
          ruleId: "RG001",
          severity: "critical",
          title: "Sensitive exported function lacks caller authorization check",
          file: file.name,
          line,
          snippet: getLineText(file.content, line),
          recommendation:
            "Verify `cur.Previous().Address()` against an owner/admin/allowed address before mutating state.",
          fixPatch: `+ if cur.Previous().Address() != owner {\n+   panic("unauthorized")\n+ }`,
        });
      }
    }
  }
  return findings;
}

/**
 * RG002: Detects unbounded `avl.Tree.Iterate(...)` calls that lack a cap/limit condition.
 */
function checkUnboundedIteration(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const iterateRe = /\.Iterate\s*\([^)]*func\s*\([^)]*\)\s*bool\s*\{/g;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = iterateRe.exec(file.content)) !== null) {
      const line = getLineNumber(file.content, m.index);
      const bodyWindow = file.content.slice(m.index, m.index + 600);
      const hasBound =
        bodyWindow.includes("return true") ||
        bodyWindow.includes("limit") ||
        bodyWindow.includes("max") ||
        bodyWindow.includes("count >=") ||
        bodyWindow.includes("count >");

      if (!hasBound) {
        findings.push({
          ruleId: "RG002",
          severity: "high",
          title: "Unbounded AVL tree iteration (DoS / gas exhaustion risk)",
          file: file.name,
          line,
          snippet: getLineText(file.content, line),
          recommendation:
            "Return `true` from the `Iterate` callback once a page size or maximum item limit is reached.",
          fixPatch: `+ count := 0\n  tree.Iterate("", "", func(k string, v any) bool {\n+   count++\n+   return count >= 50\n  })`,
        });
      }
    }
  }
  return findings;
}

/**
 * RG003: Detects ignored return values (`_ = ...`).
 */
function checkIgnoredReturns(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const ignoredErrRe = /^\s*_\s*=\s*[A-Za-z0-9_.]+\(/gm;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = ignoredErrRe.exec(file.content)) !== null) {
      const line = getLineNumber(file.content, m.index);
      findings.push({
        ruleId: "RG003",
        severity: "medium",
        title: "Return value / potential error explicitly ignored",
        file: file.name,
        line,
        snippet: getLineText(file.content, line),
        recommendation: "Check and handle returned errors or booleans instead of discarding with `_ =`.",
      });
    }
  }
  return findings;
}

/**
 * RG004: Ensures a Realm (`gno.land/r/...`) defines `Render(path string) string`.
 */
function checkRenderEntrypoint(files: SourceFile[], targetPath: string): Finding[] {
  const isRealm = targetPath.includes("/r/") || !targetPath.includes("/p/");
  if (!isRealm) return [];

  const hasRender = files.some(
    (f) => isGnoCodeFile(f.name) && /func\s+Render\s*\([^)]*string\)\s*string/.test(f.content)
  );
  if (hasRender) return [];

  return [
    {
      ruleId: "RG004",
      severity: "medium",
      title: "Realm missing `Render(path string) string` entrypoint",
      file: files.find((f) => isGnoCodeFile(f.name))?.name ?? "realm",
      line: 1,
      snippet: "func Render(path string) string",
      recommendation:
        "Implement `Render(path string) string` so users and `gnoweb` can inspect realm state directly.",
      fixPatch: `+ func Render(path string) string {\n+   return "# Realm Status\\n"\n+ }`,
    },
  ];
}

/**
 * RG005: Checks for presence of `*_test.gno` unit tests.
 */
function checkUnitTestsPresent(files: SourceFile[]): Finding[] {
  const hasTests = files.some((f) => f.name.endsWith("_test.gno"));
  if (hasTests) return [];

  return [
    {
      ruleId: "RG005",
      severity: "low",
      title: "No `*_test.gno` unit tests found",
      file: files.find((f) => isGnoCodeFile(f.name))?.name ?? "package",
      line: 1,
      snippet: "(missing *_test.gno)",
      recommendation: "Add `*_test.gno` tests and run `gno test` to verify contract behavior.",
    },
  ];
}

/**
 * RG006: Checks for `gnomod.toml` manifest.
 */
function checkMetadataAndDocs(files: SourceFile[]): Finding[] {
  if (files.some((f) => f.name === "gnomod.toml")) return [];
  return [
    {
      ruleId: "RG006",
      severity: "info",
      title: "Missing `gnomod.toml` manifest",
      file: "gnomod.toml",
      line: 1,
      snippet: "(missing gnomod.toml)",
      recommendation: 'Include `gnomod.toml` with `module` and `gno = "0.9"`.',
    },
  ];
}

/**
 * RG007: Flags OriginCaller() / IsUser() phishing risks in authorization checks.
 */
function checkOriginPhishing(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const originRe = /(runtime\.OriginCaller\(\)|\.Origin\(\)\.Address\(\)|\.IsUser\(\))/g;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = originRe.exec(file.content)) !== null) {
      const line = getLineNumber(file.content, m.index);
      const snippet = getLineText(file.content, line);
      const isIsUser = m[0] === ".IsUser()";
      findings.push({
        ruleId: "RG007",
        severity: "high",
        title: isIsUser
          ? "Prefer `IsUserCall()` over `IsUser()` for EOA verification"
          : "Origin-based caller check vulnerable to intermediary realm phishing",
        file: file.name,
        line,
        snippet,
        recommendation: isIsUser
          ? "Use `cur.Previous().IsUserCall()` or `runtime.AssertOriginCall()` instead of `IsUser()`."
          : "Use `cur.Previous().Address()` for direct-caller authorization so malicious intermediary realms cannot impersonate users.",
        fixPatch: isIsUser
          ? `- ${snippet}\n+ if !runtime.CurrentRealm().IsUserCall() { panic("EOA only") }`
          : `- ${snippet}\n+ caller := cur.Previous().Address()`,
      });
    }
  }
  return findings;
}

/**
 * RG008: Flags persisted banker instances stored in package-level variables (capability leak).
 */
function checkPersistedBanker(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const bankerVarRe = /(?:var\s+\w+\s+banker\.Banker|\w+\s*=\s*banker\.NewBanker\()/g;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = bankerVarRe.exec(file.content)) !== null) {
      const line = getLineNumber(file.content, m.index);
      findings.push({
        ruleId: "RG008",
        severity: "high",
        title: "Persisted banker capability at package scope",
        file: file.name,
        line,
        snippet: getLineText(file.content, line),
        recommendation:
          "Never store `banker.Banker` in package-level state; obtain a fresh `banker.NewBanker(banker.BankerTypeRealmSend)` inside the crossing function.",
      });
    }
  }
  return findings;
}

/**
 * RG009: Flags `panic(...)` inside `Render(...)` which breaks `gnoweb` page rendering.
 */
function checkRenderPanic(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const renderFnRe = /func\s+Render\s*\([^)]*string\)\s*string\s*\{/g;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = renderFnRe.exec(file.content)) !== null) {
      const window = file.content.slice(m.index, m.index + 900);
      const panicMatch = /\bpanic\s*\(/.exec(window);
      if (panicMatch) {
        const line = getLineNumber(file.content, m.index + panicMatch.index);
        findings.push({
          ruleId: "RG009",
          severity: "medium",
          title: "`panic()` inside `Render()` can break `gnoweb` UI",
          file: file.name,
          line,
          snippet: getLineText(file.content, line),
          recommendation:
            "Return a friendly Markdown error message (e.g. `404 Not Found`) instead of panicking inside `Render()`.",
        });
      }
    }
  }
  return findings;
}

/**
 * RG010: Flags `cross(cur)` external calls followed by state mutations (CEI / callback risk).
 */
function checkCrossCallOrdering(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const crossCallRe = /\w+\.\w+\s*\(\s*cross\s*\(\s*cur\s*\)/g;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;
    let m: RegExpExecArray | null;
    while ((m = crossCallRe.exec(file.content)) !== null) {
      const afterWindow = file.content.slice(m.index, m.index + 300);
      const mutAfter = /\n\s*[a-zA-Z0-9_.\[\]]+\s*(?:=|\+=|-=|\+\+|--)\s*/.exec(afterWindow);
      if (mutAfter && !afterWindow.slice(0, mutAfter.index).includes("}")) {
        const line = getLineNumber(file.content, m.index);
        findings.push({
          ruleId: "RG010",
          severity: "medium",
          title: "State mutation after `cross(cur)` external realm call (CEI violation)",
          file: file.name,
          line,
          snippet: getLineText(file.content, line),
          recommendation:
            "Follow Checks-Effects-Interactions: update local realm state before calling external realms with `cross(cur)`.",
        });
      }
    }
  }
  return findings;
}

export function runAllRules(files: SourceFile[], targetPath: string): Finding[] {
  return [
    ...checkInterrealmSafety(files),
    ...checkUnboundedIteration(files),
    ...checkIgnoredReturns(files),
    ...checkRenderEntrypoint(files, targetPath),
    ...checkUnitTestsPresent(files),
    ...checkMetadataAndDocs(files),
    ...checkOriginPhishing(files),
    ...checkPersistedBanker(files),
    ...checkRenderPanic(files),
    ...checkCrossCallOrdering(files),
  ];
}
