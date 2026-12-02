import type { AuditResult, Severity } from "./types.js";

function toSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

/**
 * Formats a RealmGuard AuditResult as SARIF v2.1.0 for GitHub Code Scanning.
 */
export function toSarif(result: AuditResult) {
  const uniqueRules = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const f of result.findings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
      });
    }
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RealmGuard",
            version: "0.2.0",
            informationUri: "https://github.com/nquangnhan216/realmguard",
            rules: Array.from(uniqueRules.values()),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.title}. ${f.recommendation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
        })),
      },
    ],
  };
}
