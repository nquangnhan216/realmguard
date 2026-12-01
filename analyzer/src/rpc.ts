import type { SourceFile } from "./types.js";

export const DEFAULT_RPC_URL = "https://rpc.onyx.testnets.gno.land:443";

interface AbciQueryResponse {
  result?: {
    response?: {
      ResponseBase?: {
        Error?: unknown;
        Data?: string | null;
      };
      Value?: string | null;
    };
  };
  error?: { message?: string };
}

function decodeBase64(b64: string | null | undefined): string {
  if (!b64) return "";
  return Buffer.from(b64, "base64").toString("utf8");
}

export async function abciQuery(
  path: string,
  data: string,
  rpcUrl = DEFAULT_RPC_URL
): Promise<string> {
  const hexData = "0x" + Buffer.from(data, "utf8").toString("hex");
  const url = `${rpcUrl.replace(/\/$/, "")}/abci_query?path=${encodeURIComponent(`"${path}"`)}&data=${encodeURIComponent(hexData)}`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`RPC HTTP ${res.status} querying ${path}`);
  }
  const json = (await res.json()) as AbciQueryResponse;
  if (json.error?.message) {
    throw new Error(`RPC error: ${json.error.message}`);
  }
  const resp = json.result?.response;
  if (resp?.ResponseBase?.Error) {
    throw new Error(`ABCI error: ${JSON.stringify(resp.ResponseBase.Error)}`);
  }
  const b64 = resp?.ResponseBase?.Data ?? resp?.Value;
  return decodeBase64(b64);
}

export async function fetchPackageFiles(
  pkgPath: string,
  rpcUrl = DEFAULT_RPC_URL
): Promise<SourceFile[]> {
  const cleanPath = pkgPath.trim().replace(/\/+$/, "");
  const listing = await abciQuery("vm/qfile", cleanPath, rpcUrl);
  if (!listing) {
    throw new Error(`No files found at ${cleanPath}`);
  }

  const fileNames = listing
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && (s.endsWith(".gno") || s === "gnomod.toml" || s === "README.md"));

  const files: SourceFile[] = [];
  for (const name of fileNames) {
    const content = await abciQuery("vm/qfile", `${cleanPath}/${name}`, rpcUrl);
    files.push({ name, content });
  }
  return files;
}

export async function queryRender(
  pkgPath: string,
  renderPath = "",
  rpcUrl = DEFAULT_RPC_URL
): Promise<string> {
  const cleanPath = pkgPath.trim().replace(/\/+$/, "");
  return abciQuery("vm/qrender", `${cleanPath}:${renderPath}`, rpcUrl);
}

export async function queryEval(
  pkgPath: string,
  expr: string,
  rpcUrl = DEFAULT_RPC_URL
): Promise<string> {
  const cleanPath = pkgPath.trim().replace(/\/+$/, "");
  return abciQuery("vm/qeval", `${cleanPath}.${expr}`, rpcUrl);
}
