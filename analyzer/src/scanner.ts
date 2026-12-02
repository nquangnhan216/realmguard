import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { runAllRules } from "./rules.js";
import type { AuditCounts, AuditResult, Finding, SourceFile } from "./types.js";

const DEFAULT_REGISTRY_PATH = "gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2";

const SEVERITY_PENALTY: Record<Finding["severity"], number> = {
  critical: 35,
  high: 20,
  medium: 10,
  low: 5,
  info: 2,
};

export function computeSourceHash(files: SourceFile[]): string {
  const hash = createHash("sha256");
  const sorted = [...files]
    .filter((f) => f.name.endsWith(".gno") || f.name === "gnomod.toml")
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const f of sorted) {
    hash.update(f.name);
    hash.update("\n");
    hash.update(f.content.replace(/\r\n/g, "\n"));
    hash.update("\n");
  }
  return hash.digest("hex");
}

function countSeverities(findings: Finding[]): AuditCounts {
  const counts: AuditCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}

function computeScore(findings: Finding[]): number {
  let score = 100;
  for (const f of findings) {
    score -= SEVERITY_PENALTY[f.severity];
  }
  return Math.max(0, Math.min(100, score));
}

function buildSummary(score: number, counts: AuditCounts, findings: Finding[]): string {
  if (findings.length === 0) {
    return `Score ${score}/100. All RealmGuard checks passed.`;
  }
  const topRules = [...new Set(findings.map((f) => f.ruleId))].slice(0, 4).join(", ");
  const raw = `Score ${score}/100 (${counts.critical}C/${counts.high}H/${counts.medium}M/${counts.low}L). Rules: ${topRules}`;
  return raw.slice(0, 500);
}

function quoteArg(value: string): string {
  return `"${value.replace(/"/g, '\\"')}"`;
}

export function buildSubmitCommand(
  result: Omit<AuditResult, "gnokeyCommand">,
  registryPath = DEFAULT_REGISTRY_PATH,
  rpcUrl = "https://rpc.onyx.testnets.gno.land:443",
  chainId = "onyx-1",
  keyName = "<your-key>"
): string {
  return [
    "gnokey maketx call",
    `--pkgpath=${quoteArg(registryPath)}`,
    `--func="SubmitAudit"`,
    `--args=${quoteArg(result.targetPath)}`,
    `--args=${quoteArg(result.sourceHash)}`,
    `--args=${quoteArg(String(result.score))}`,
    `--args=${quoteArg(String(result.counts.critical))}`,
    `--args=${quoteArg(String(result.counts.high))}`,
    `--args=${quoteArg(String(result.counts.medium))}`,
    `--args=${quoteArg(String(result.counts.low))}`,
    `--args=${quoteArg(result.summary)}`,
    `--gas-fee="1000000ugnot"`,
    `--gas-wanted="5000000"`,
    `--remote=${quoteArg(rpcUrl)}`,
    `--chainid=${quoteArg(chainId)}`,
    `--broadcast=true`,
    keyName,
  ].join(" ");
}

export function scanSourceFiles(
  targetPath: string,
  files: SourceFile[],
  options?: { registryPath?: string; rpcUrl?: string; chainId?: string }
): AuditResult {
  const sourceHash = computeSourceHash(files);
  const findings = runAllRules(files, targetPath);
  const counts = countSeverities(findings);
  const score = computeScore(findings);
  const status: AuditResult["status"] =
    counts.critical === 0 && score >= 80
      ? "PASS"
      : counts.critical === 0 && score >= 50
        ? "WARN"
        : "FAIL";
  const summary = buildSummary(score, counts, findings);
  const filesAnalyzed = files.map((f) => f.name).sort();

  const partial = {
    targetPath,
    sourceHash,
    score,
    status,
    counts,
    findings,
    summary,
    filesAnalyzed,
  };

  return {
    ...partial,
    gnokeyCommand: buildSubmitCommand(
      partial,
      options?.registryPath ?? DEFAULT_REGISTRY_PATH,
      options?.rpcUrl ?? "https://rpc.onyx.testnets.gno.land:443",
      options?.chainId ?? "onyx-1"
    ),
  };
}

export async function scanLocalDirectory(
  dirPath: string,
  targetPath?: string,
  options?: { registryPath?: string; rpcUrl?: string; chainId?: string }
): Promise<AuditResult> {
  const entries = await readdir(dirPath, { withFileTypes: true });
  const files: SourceFile[] = [];

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (entry.name.endsWith(".gno") || entry.name === "gnomod.toml" || entry.name === "README.md") {
      const content = await readFile(path.join(dirPath, entry.name), "utf8");
      files.push({ name: entry.name, content });
    }
  }

  let resolvedTarget = targetPath;
  if (!resolvedTarget) {
    const mod = files.find((f) => f.name === "gnomod.toml");
    const match = mod?.content.match(/module\s*=\s*"([^"]+)"/);
    resolvedTarget = match?.[1] ?? `gno.land/r/local/${path.basename(dirPath)}`;
  }

  return scanSourceFiles(resolvedTarget, files, options);
}
