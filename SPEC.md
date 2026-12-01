# RealmGuard Specification

## Problem Statement

Gno.land smart contracts (Realms) are deployed as human-readable Go-like source code. While this transparency is a strength, developers new to Gno frequently ship subtle security and reliability bugs—such as missing `cross(cur)` interrealm checks, unguarded `panic` calls, unbounded loops over growing state, missing input validation, or missing unit tests and `Render()` entrypoints. Meanwhile, end users interacting with new realms on testnet have no quick, verifiable way to see whether a realm has passed basic automated safety checks.

## Solution

**RealmGuard** is an automated security/quality scanner and on-chain attestation registry for Gno.land Realms:

1. **Analyzer Engine (CLI & MCP Tool):** Reads `.gno` source files either from a local folder or directly from a live Gno.land RPC (`vm/qfile`), runs deterministic static analysis rules tailored to Gno semantics, computes a 0–100 safety score with line-level findings and fix suggestions, and computes a deterministic SHA-256 hash of the audited source.
2. **On-Chain Registry Realm (Gno.land `onyx-1` testnet):** A genuine Gno Realm that stores audit attestations keyed by realm path and source hash, enforces validation/anti-spam rules, and renders a clean Markdown report and verification badge via `Render()`.
3. **Web Dashboard:** A lightweight web interface where anyone can paste a testnet realm path (e.g. `gno.land/r/...`), inspect its source & security score in real time, and view existing on-chain attestations from the RealmGuard registry.

## User Stories

1. As a Gno developer, I want to scan a local Gno realm directory from the CLI before deploying, so that I catch interrealm, panic, and gas-limit pitfalls early.
2. As a Gno developer, I want each finding to show the rule ID, severity, affected file/line, and a concrete fix recommendation, so that I can remediate issues quickly.
3. As a Gno developer, I want to scan any realm already deployed on the `onyx-1` testnet by its package path, so that I don't need to clone its repository first.
4. As a Gno developer or AI coding agent, I want to invoke RealmGuard as an MCP tool, so that an AI assistant can automatically audit and fix Gno code during development.
5. As an auditor or developer, I want to publish a scan result (target realm path, source SHA-256, score, pass/fail summary) to the RealmGuard Gno Realm on `onyx-1`, so that the attestation is publicly verifiable on-chain.
6. As an end user, I want to open the RealmGuard realm page in `gnoweb` or the Web Dashboard and see a realm's latest safety score, source hash match status, and breakdown of passed/failed checks, so that I can decide whether to trust it.
7. As an end user, I want the registry to flag when a realm's on-chain source hash no longer matches the audited hash, so that stale audits after code changes are immediately obvious.
8. As a hackathon judge, I want to run a single web UI or CLI command against live `onyx-1` realms and see real results without complex setup, so that I can verify everything works end-to-end.

## Implementation Decisions

- **Workspace Structure:** Monorepo with three clean modules:
  - Gno Realm module (`realm/`): Written in pure Gno (`gnomod.toml`, `realmguard.gno`, `realmguard_test.gno`).
  - Analyzer & MCP/CLI module (`analyzer/`): Written in TypeScript (Node.js 24+), shared core library used by CLI, MCP server, and Web API.
  - Web Dashboard (`web/`): Lightweight frontend + local API bridge (or static/Next/Vite app) that queries Gno RPC directly or via the analyzer core.
- **Static Analysis Rules (Initial Set):**
  - `RG001` (Critical): Crossing/public state-mutating functions missing `cross(cur)` or caller authorization (`std.PreviousRealm()` / `runtime.PreviousRealm()`).
  - `RG002` (High): Unbounded iteration over `avl.Tree` or slices in public/crossing functions without pagination or cap.
  - `RG003` (Medium): Direct `panic(...)` on user-controlled input instead of explicit error/assert pattern or clear guard.
  - `RG004` (Medium): Missing `Render(path string) string` entrypoint on a Realm (`r/`).
  - `RG005` (Low): Missing `*_test.gno` test files in the package directory.
  - `RG006` (Info): Missing `gnomod.toml` or `README.md` documentation.
- **On-Chain Registry Interface:**
  - `SubmitAudit(cur realm, targetPath string, sourceHash string, score int, criticalCount int, highCount int, summary string)`: Validates inputs (non-empty path, valid 64-char hex SHA-256, score `0..100`), records attestation keyed by `targetPath` + `sourceHash`, and updates latest index.
  - `GetLatestAudit(targetPath string) string`: JSON/structured query helper for `qeval`.
  - `Render(path string) string`: Lists recently audited realms at root `""`, or renders detailed audit history + badge for `?realm=<targetPath>`.
- **Naming Compliance:** Project name is **RealmGuard** (does not start with `"Gno"` per hackathon rules).

## Testing Decisions

- **Gno Realm Tests:** Test external behavior of `SubmitAudit`, `GetLatestAudit`, and `Render` using `gno test` (valid submissions, invalid score/hash rejection, multiple audits per realm, `Render` output formatting).
- **Analyzer Tests:** Test the analyzer engine against fixture `.gno` contracts (both intentionally vulnerable contracts and clean reference contracts) to verify rule detection, scoring, and SHA-256 hashing.
- **Integration Verification:** Test against local `gnodev` and live `onyx-1` RPC (`https://rpc.onyx.testnets.gno.land:443`) and verify the Web Dashboard using Chrome DevTools.

## Out of Scope

- Full symbolic execution or formal verification of arbitrary Gno ASTs.
- Mainnet deployment or token/staking incentives.
- Multi-chain support outside Gno.land.
