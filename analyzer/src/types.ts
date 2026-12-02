export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface SourceFile {
  name: string;
  content: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  snippet: string;
  recommendation: string;
  fixPatch?: string;
  regressionTest?: string;
}

export interface AuditCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface AuditResult {
  targetPath: string;
  sourceHash: string;
  score: number;
  status: "PASS" | "WARN" | "FAIL";
  counts: AuditCounts;
  findings: Finding[];
  summary: string;
  filesAnalyzed: string[];
  gnokeyCommand: string;
}
