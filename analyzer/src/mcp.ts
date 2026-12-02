import readline from "node:readline";
import { DEFAULT_RPC_URL, fetchPackageFiles, queryEval } from "./rpc.js";
import { scanLocalDirectory, scanSourceFiles } from "./scanner.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

function send(msg: unknown): void {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

const TOOLS = [
  {
    name: "scan_local_realm",
    description: "Run RealmGuard static security & quality checks on a local Gno realm directory.",
    inputSchema: {
      type: "object",
      properties: {
        dirPath: { type: "string", description: "Absolute or relative path to the local Gno package directory" },
        targetPath: { type: "string", description: "Optional Gno package path (e.g. gno.land/r/user/app)" },
      },
      required: ["dirPath"],
    },
  },
  {
    name: "scan_testnet_realm",
    description: "Fetch a live Gno realm from onyx-1 (or custom RPC) and run RealmGuard security checks.",
    inputSchema: {
      type: "object",
      properties: {
        pkgPath: { type: "string", description: "Gno package path, e.g. gno.land/r/demo/counter" },
        rpcUrl: { type: "string", description: "Optional RPC URL (defaults to onyx-1)" },
      },
      required: ["pkgPath"],
    },
  },
  {
    name: "get_onchain_audit",
    description: "Query the RealmGuard on-chain registry for the latest audit attestation of a realm.",
    inputSchema: {
      type: "object",
      properties: {
        pkgPath: { type: "string", description: "Target realm path to look up" },
        registryPath: { type: "string", description: "RealmGuard registry path" },
        rpcUrl: { type: "string", description: "Optional RPC URL" },
      },
      required: ["pkgPath"],
    },
  },
  {
    name: "generate_remediation",
    description: "Scan a local Gno realm and return deterministic diff patches and regression test stubs for every finding.",
    inputSchema: {
      type: "object",
      properties: {
        dirPath: { type: "string", description: "Path to the local Gno package directory" },
        targetPath: { type: "string", description: "Optional Gno package path" },
      },
      required: ["dirPath"],
    },
  },
];

async function handleRequest(req: JsonRpcRequest): Promise<void> {
  if (req.id === undefined) return;

  try {
    if (req.method === "initialize") {
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "realmguard-mcp", version: "0.1.0" },
        },
      });
      return;
    }

    if (req.method === "tools/list") {
      send({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } });
      return;
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, string>;

      let data: unknown;
      if (name === "scan_local_realm") {
        data = await scanLocalDirectory(args.dirPath, args.targetPath);
      } else if (name === "scan_testnet_realm") {
        const rpc = args.rpcUrl || DEFAULT_RPC_URL;
        const files = await fetchPackageFiles(args.pkgPath, rpc);
        data = scanSourceFiles(args.pkgPath, files, { rpcUrl: rpc });
      } else if (name === "get_onchain_audit") {
        const rpc = args.rpcUrl || DEFAULT_RPC_URL;
        const registry = args.registryPath || "gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2";
        const raw = await queryEval(registry, `GetLatestAudit(${JSON.stringify(args.pkgPath)})`, rpc);
        data = { registry, targetPath: args.pkgPath, raw };
      } else if (name === "generate_remediation") {
        const res = await scanLocalDirectory(args.dirPath, args.targetPath);
        data = {
          targetPath: res.targetPath,
          score: res.score,
          remediations: res.findings.map((f) => ({
            ruleId: f.ruleId,
            file: f.file,
            line: f.line,
            recommendation: f.recommendation,
            fixPatch: f.fixPatch ?? null,
            regressionTest: f.regressionTest ?? null,
          })),
        };
      } else {
        throw new Error(`Unknown tool: ${name}`);
      }

      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        },
      });
      return;
    }

    send({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    });
  } catch (err) {
    send({
      jsonrpc: "2.0",
      id: req.id,
      error: {
        code: -32000,
        message: err instanceof Error ? err.message : String(err),
      },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed) as JsonRpcRequest;
    void handleRequest(parsed);
  } catch {
    // ignore malformed lines
  }
});
