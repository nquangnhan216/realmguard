# RealmGuard

**Automated Security & Quality Scanner, Remediation Engine, and Composable On-Chain Audit Registry for Gno.land Realms**

Built for the **Gnome Tavern Hackathon | Gno.land**.

- **Live On-Chain Registry (`onyx-1`):** https://onyx.testnets.gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2
- **Realm Package Path:** `gno.land/r/g1rlwpr332rvrjw773vxrfvc5fm6h52hl7tpzyl9/realmguard_v2`
- **Public Web Scanner (GitHub Pages):** https://nquangnhan216.github.io/realmguard/ *(zero-install browser scanner via ABCI `vm/qfile` + `vm/qeval`)*

---

## Why RealmGuard?

Gno.land smart contracts (Realms) are deployed as readable Go-like source code. **RealmGuard** catches Gno-specific security & reliability bugs before deployment, generates deterministic **diff patches & regression test stubs**, outputs **SARIF v2.1.0** for GitHub Code Scanning, and publishes verifiable SHA-256 audit attestations on-chain with a **composable cross-realm trust gate** (`IsTrusted`, `VerifySourceHash`).

---

## Security & Quality Rules (`RG001`–`RG010`)

| Rule | Severity | Description |
| --- | --- | --- |
| `RG001` | Critical / High | Missing `cur realm` / `cur.Previous().Address()` authorization on state-mutating functions; deprecated `std.PreviousRealm` API |
| `RG002` | High | Unbounded `avl.Tree.Iterate(...)` loops (gas exhaustion / DoS risk) |
| `RG003` | Medium | Explicitly ignored return values (`_ = ...`) |
| `RG004` | Medium | Realm missing `Render(path string) string` entrypoint |
| `RG005` | Low | Missing `*_test.gno` unit tests |
| `RG006` | Info | Missing `gnomod.toml` manifest |
| `RG007` | High | `OriginCaller()` / `IsUser()` phishing risk (prefer `cur.Previous().Address()` / `IsUserCall()`) |
| `RG008` | High | Persisted `banker.Banker` at package scope (capability leak across calls) |
| `RG009` | Medium | `panic()` inside `Render()` breaking `gnoweb` UI |
| `RG010` | Medium | State mutation after `cross(cur)` external realm call (Checks-Effects-Interactions violation) |

---

## Composable On-Chain Registry (`realm/`)

The Gno Realm (`gno = "0.9"`) provides:
- `SubmitAudit(cur realm, targetPath, sourceHash, score, criticalCount, highCount, mediumCount, lowCount, summary)`
- `GetLatestAudit(targetPath string) string` — JSON response for `vm/qeval`
- `IsTrusted(targetPath string, minScore int) bool` — Composable cross-realm gate (`criticalCount == 0 && score >= minScore`)
- `VerifySourceHash(targetPath string, expectedHash string) bool` — Verifies live code hash matches audited hash
- `Render(path string) string` — Markdown dashboard & per-realm audit history (`PASS` / `WARN` / `FAIL`)

---

## Quick Start (3 Minutes)

### 1. Run Gno Realm Tests

```powershell
cd realm
gno test -v .
```

### 2. Build & Test Analyzer

```powershell
cd analyzer
npm install
npm run build
npm test
```

### 3. Scan a Local Realm or Live `onyx-1` Realm

```powershell
# Scan local realm with remediation patches
node dist/cli.js scan ../realm --fix

# Scan a live realm on onyx-1 testnet
node dist/cli.js scan gno.land/r/demo/profile --rpc https://rpc.onyx.testnets.gno.land:443

# Output SARIF v2.1.0 for GitHub Code Scanning
node dist/cli.js scan ../realm --sarif > realmguard.sarif
```

### 4. Start the Local Web Dashboard

```powershell
cd analyzer
npm run web
# Open http://localhost:4173
```

### 5. Run as an MCP Server (4 Tools)

Exposes `scan_local_realm`, `scan_testnet_realm`, `get_onchain_audit`, and `generate_remediation`:

```powershell
cd analyzer
node dist/mcp.js
```

### 6. Drop-In GitHub Action (`action.yml`)

```yaml
- uses: nquangnhan216/realmguard@main
  with:
    path: ./realm
    sarif-file: realmguard.sarif
```
