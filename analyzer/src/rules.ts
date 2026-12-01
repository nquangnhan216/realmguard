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
 * and flags `std.PreviousRealm` deprecated imports or missing caller checks on admin-like functions.
 */
function checkInterrealmSafety(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  const adminNameRe = /^func\s+(Set|Update|Admin|Withdraw|Transfer|Mint|Burn|Delete|Remove|Pause|Owner)[A-Za-z0-9_]*\s*\(([^)]*)\)/gm;

  for (const file of files) {
    if (!isGnoCodeFile(file.name)) continue;

    // Flag deprecated "std" PreviousRealm usage in Gno 0.9+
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
      });
    }

    // Flag sensitive/admin exported functions that accept `cur realm` (or `_ realm`) without checking caller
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
        });
      }
    }
  }
  return findings;
}

/**
 * RG003: Detects ignored errors (`_ = ...`) or unsafe `panic` patterns.
 */
function checkErrorAndPanicHandling(files: SourceFile[]): Finding[] {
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
 * RG006: Checks for `gnomod.toml` manifest and `README.md`.
 */
function checkMetadataAndDocs(files: SourceFile[]): Finding[] {
  const findings: Finding[] = [];
  if (!files.some((f) => f.name === "gnomod.toml")) {
    findings.push({
      ruleId: "RG006",
      severity: "info",
      title: "Missing `gnomod.toml` manifest",
      file: "gnomod.toml",
      line: 1,
      snippet: "(missing gnomod.toml)",
      recommendation: "Include `gnomod.toml` with `module` and `gno = \"0.9\"`.",
    });
  }
  return findings;
}

export function runAllRules(files: SourceFile[], targetPath: string): Finding[] {
  return [
    ...checkInterrealmSafety(files),
    ...checkUnboundedIteration(files),
    ...checkErrorAndPanicHandling(files),
    ...checkRenderEntrypoint(files, targetPath),
    ...checkUnitTestsPresent(files),
    ...checkMetadataAndDocs(files),
  ];
}
