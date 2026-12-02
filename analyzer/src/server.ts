import http from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_RPC_URL, fetchPackageFiles, queryEval, queryRender } from "./rpc.js";
import { scanLocalDirectory, scanSourceFiles } from "./scanner.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../../web");
const PORT = Number(process.env.PORT ?? 4173);

function sendJson(res: http.ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(JSON.stringify(data));
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);

    if (url.pathname === "/api/health") {
      sendJson(res, 200, { ok: true, rpc: DEFAULT_RPC_URL });
      return;
    }

    if (url.pathname === "/api/scan") {
      const target = (url.searchParams.get("target") ?? "").trim();
      const rpcUrl = (url.searchParams.get("rpc") ?? DEFAULT_RPC_URL).trim();
      const registryPath = (url.searchParams.get("registry") ?? "gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2").trim();

      if (!target) {
        sendJson(res, 400, { error: "Missing 'target' parameter (e.g. gno.land/r/demo/profile)" });
        return;
      }

      const result = target === "local:realm"
        ? await scanLocalDirectory(path.resolve(__dirname, "../../realm"), "gno.land/r/realmguard/registry", {
            registryPath,
            rpcUrl,
          })
        : scanSourceFiles(target, await fetchPackageFiles(target, rpcUrl), {
            registryPath,
            rpcUrl,
          });

      let onchainAudit: Record<string, unknown> | null = null;
      try {
        const evalRes = await queryEval(
          registryPath,
          `GetLatestAudit(${JSON.stringify(result.targetPath)})`,
          rpcUrl
        );
        const match = evalRes.match(/^\("((?:[^"\\]|\\.)*)"\s+string\)/);
        if (match && match[1]) {
          const unescaped = JSON.parse(`"${match[1]}"`) as string;
          if (unescaped) {
            onchainAudit = JSON.parse(unescaped) as Record<string, unknown>;
          }
        }
      } catch {
        // Registry may not be deployed at this path yet; ignore
      }

      sendJson(res, 200, { ...result, onchainAudit });
      return;
    }

    if (url.pathname === "/api/registry") {
      const registryPath = (url.searchParams.get("registry") ?? "gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2").trim();
      const rpcUrl = (url.searchParams.get("rpc") ?? DEFAULT_RPC_URL).trim();
      const markdown = await queryRender(registryPath, "", rpcUrl);
      sendJson(res, 200, { registryPath, markdown });
      return;
    }

    // Serve static index.html
    const html = await readFile(path.join(WEB_DIR, "index.html"), "utf8");
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  } catch (err) {
    sendJson(res, 500, {
      error: err instanceof Error ? err.message : String(err),
    });
  }
});

server.listen(PORT, () => {
  console.log(`RealmGuard Dashboard running at http://localhost:${PORT}`);
});
