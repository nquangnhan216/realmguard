#!/usr/bin/env node
import { stat } from "node:fs/promises";
import { DEFAULT_RPC_URL, fetchPackageFiles } from "./rpc.js";
import { toSarif } from "./sarif.js";
import { scanLocalDirectory, scanSourceFiles } from "./scanner.js";

function printHelp(): void {
  console.log(`RealmGuard CLI — Security & Quality Scanner for Gno.land Realms

Usage:
  realmguard scan <local-dir | gno.land/r/...> [--rpc <url>] [--registry <pkgpath>] [--json] [--sarif] [--fix]

Examples:
  realmguard scan ../realm
  realmguard scan gno.land/r/demo/profile --rpc https://rpc.onyx.testnets.gno.land:443
  realmguard scan ../realm --sarif > realmguard.sarif
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    return;
  }

  const command = args[0];
  if (command !== "scan" || !args[1]) {
    printHelp();
    process.exitCode = 1;
    return;
  }

  const target = args[1];
  const jsonFlag = args.includes("--json");
  const sarifFlag = args.includes("--sarif");
  const fixFlag = args.includes("--fix");
  const rpcIdx = args.indexOf("--rpc");
  const rpcUrl = rpcIdx !== -1 && args[rpcIdx + 1] ? args[rpcIdx + 1] : DEFAULT_RPC_URL;
  const regIdx = args.indexOf("--registry");
  const registryPath = regIdx !== -1 && args[regIdx + 1] ? args[regIdx + 1] : undefined;

  let isLocal = false;
  try {
    const s = await stat(target);
    isLocal = s.isDirectory();
  } catch {
    isLocal = false;
  }

  const result = isLocal
    ? await scanLocalDirectory(target, undefined, { registryPath, rpcUrl })
    : scanSourceFiles(target, await fetchPackageFiles(target, rpcUrl), { registryPath, rpcUrl });

  if (sarifFlag) {
    console.log(JSON.stringify(toSarif(result), null, 2));
    return;
  }

  if (jsonFlag) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log(`\n=== RealmGuard Audit: ${result.targetPath} ===`);
  console.log(`Status      : ${result.status} (${result.score}/100)`);
  console.log(`Source Hash : ${result.sourceHash}`);
  console.log(
    `Findings    : ${result.counts.critical} Critical, ${result.counts.high} High, ${result.counts.medium} Medium, ${result.counts.low} Low, ${result.counts.info} Info`
  );
  console.log(`Files       : ${result.filesAnalyzed.join(", ")}\n`);

  if (result.findings.length === 0) {
    console.log("No issues found.\n");
  } else {
    for (const f of result.findings) {
      console.log(`[${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
      console.log(`  Location : ${f.file}:${f.line}`);
      console.log(`  Code     : ${f.snippet}`);
      console.log(`  Fix      : ${f.recommendation}`);
      if (fixFlag && f.fixPatch) {
        console.log(`  Patch    :\n${f.fixPatch.split("\n").map((l) => `    ${l}`).join("\n")}`);
      }
      if (fixFlag && f.regressionTest) {
        console.log(`  Test     :\n${f.regressionTest.split("\n").map((l) => `    ${l}`).join("\n")}`);
      }
      console.log("");
    }
  }

  console.log("Submit on-chain attestation with:");
  console.log(`  ${result.gnokeyCommand}\n`);
}

main().catch((err) => {
  console.error("RealmGuard error:", err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
