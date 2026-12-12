#!/usr/bin/env node
/**
 * vet-skills — check agent skills and MCP servers before they run.
 *
 *   vet-skills check <skill>              dry-run the decision
 *   vet-skills install <skill>            check, then `npx skills add`
 *   vet-skills try <pkg|pypi:name|owner/repo|path> fetch it, run it in the honeypot, print everything it did and what it costs the agent
 *   vet-skills try <pkg|pypi:name|owner/repo|path>  fetch it, run it in the honeypot, print everything it did and what it costs the agent
  vet-skills run [--contain] [--deny t,glob*] [--net declared|hosts|off] [--secrets NAME=host,…] -- <cmd…>  guard a stdio MCP server: deny tools, pin its network, broker its secrets, log every call
  vet-skills detonate <path> [--publisher h] upload a local bundle to the sandbox and print its verdict
  vet-skills publish <path>             detonate and publish to your organization's private registry
 *   vet-skills why <skill>                last decision and the rule behind it
 *   vet-skills join <org> --token <t> [--email you@co] [--ci]   enroll this machine (or a CI runner, seat-free) in an org
 *   vet-skills leave                      back to the personal policy
 *   vet-skills policy show|set <file>     view or replace the local policy
 *   vet-skills block <skill> [--reason]   add to the personal block list
 *   vet-skills status                     org, policy version, last report, cache size
 *   vet-skills inventory [--project] [--json] per agent: MCP servers (local and remote), guarded or not, verdicts, credential names, skills, and the fix for each finding
 *   vet-skills secrets migrate [--dry-run] [--yes]   move credentials written in agent configs into the guard's store; list | set <key> | rm <key>
  vet-skills policy test <file> [--since 30d] [--org-wide]   replay recorded activity against a proposed policy; changes nothing
  vet-skills policy suggest [--since 30d] [--out file]      a starting policy from observed use, each rule with its evidence
  vet-skills guard summary [--since 2h] [--markdown] [--fail-on denied|unexpected-host|refused|any]   what the guard recorded, for a CI job
  vet-skills review-pack [--since 30d] [--out dir]   an access-review pack for this machine: inventory, policy, credentials, activity, PDF; verify <dir>
  vet-skills prove [--json]                 check that no MCP credential sits in an agent config, a running agent's environment or the guard's files
  vet-skills inventory --fix [--yes]        then offer to fix what it can: guard install and secrets migrate, one question
  vet-skills inventory --credentials        the same, by credential: for each name, every server that is handed it
  vet-skills inventory [--project] [--json] what your agents can reach: servers, guarded or not, verdicts, credential names
  vet-skills discover [--project] [--json] every MCP server, skill, plugin and hook configured on this machine
 *   vet-skills mcp                        run as an MCP server so agents can check skills themselves
  vet-skills telemetry on|off|status    anonymous usage + field signals (off for enrolled machines; VET_SKILLS_TELEMETRY=0 also works)
  vet-skills bug                        report a bug (opens the form with your CLI version and last decision filled in)
 *   vet-skills sync                       pull the org policy and apply pending removals
 *   vet-skills verify <skill|path>        check the signed verdict against what is on disk
 *   vet-skills lock                       pin every installed skill's hash + attestation in vet-skills.lock
 *   vet-skills verify --lock              offline: installed skills still match the lock and signatures verify
 *   vet-skills hook install [claude-code|cursor|codex|windsurf|gemini|grok|copilot|kiro|qwen|all]   register the hooks for that agent (all = every one found)
 *   vet-skills hook eval                  (called by the agent) read hook JSON on stdin
  vet-skills runtime [allows|revoke <id>] what installed skills did in real sessions that the sandbox never saw; scoped allows
  vet-skills canary [install|remove]    decoy credential files on this machine; any sighting in a session is proof of exfiltration
  vet-skills guard install|uninstall|status [--project]   wrap (or unwrap) every stdio MCP server in the agents' configs; status shows sessions, hosts, held calls
  vet-skills guard exec --server <n> --client <a> -- <cmd…>   (called by the agent's config) run one server under the guard with the runtime policy
 *   vet-skills hook observe               (called by the agent after each tool call) compare behavior with the sandbox trace
 *   vet-skills runtime                    deviations observed in real sessions this week
 */
import { parseArgs } from "node:util";
import { spawnSync } from "node:child_process";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { resolve, join, dirname, basename } from "node:path";
import { hostname, platform, userInfo } from "node:os";
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import { parsePolicyYaml, serializePolicyYaml } from "./policy/index.js";
import { check, renderCheck, renderOutcome } from "./check.js";
import { enroll, report, detonate, publish, discoverReport, resolveSkill } from "./api.js";
import { discoverLocal } from "./discover.js";
import { buildInventory, componentsForSync, renderInventory, renderReach } from "./inventory.js";
import { fetchTarget, tarDir } from "./try.js";
import { guard, parseRunArgs } from "./run.js";
import { serveMcp } from "./mcp.js";
import { VERSION, API, HOME, readLog, readOrg, readPolicy, readToken, stateSummary, writeOrg, writePolicy, writeToken, appendLog, setTelemetry, telemetryEnabled, markFirstRun } from "./state.js";
import { hookEval, installClaudeCodeHook, installCodexHook, installCursorHook } from "./hook.js";
import { cursorHook } from "./cursor.js";
import { renderEvidence } from "./evidence.js";
import { copilotHook, geminiHook, grokHook, installCopilotHook, installGeminiHook, installGrokHook, installKiroHook, installQwenHook, installWindsurfHook, kiroHook, qwenHook, windsurfHook } from "./agents.js";
import type { AgentKind } from "./policy/index.js";
import { applyRemovals, sync } from "./sync.js";
import { fetchKeys, readLock, verifyLock, verifyOne, writeLock, LOCKFILE } from "./attest.js";
import { observe, pruneSessions, readDeviations, readAllows, recordPrompt, revokeAllow } from "./runtime.js";
import { plantCanaries, readCanaries, removeCanaries } from "./canary.js";
import { approvePinned, execGuarded, guardStatus, installGuard, parseExecArgs, uninstallGuard } from "./guard.js";
import { guardPosture } from "./sync.js";
import { funnelGuardInstall } from "./api.js";
import { homedir } from "node:os";
import { c } from "./render.js";
import { approveRemote, execRemote } from "./remote.js";
import { SecretStore } from "./store.js";
import { fixCmd, proveCmd, secretsCmd } from "./secrets.js";
import { summaryCmd } from "./summary.js";
import { reviewPackCmd } from "./localpack.js";
import { policySuggestCmd, policyTestCmd } from "./policytest.js";
import { approvalsCmd, diffCmd, reviewCmd, threatsCmd } from "./org.js";

// `run` and `guard exec` own everything after them (their own flags, then `--` and the server command); the shared parser never sees them.
const RUN_AT = process.argv.indexOf("run", 2);
const GUARD_EXEC = process.argv[2] === "guard" && (process.argv[3] === "exec" || process.argv[3] === "remote");
/** review / approvals / threats take their own flags (--month, --from, --by …); they parse process.argv themselves. */
const ORG_CMD = ["review", "approvals", "threats", "diff"].includes(process.argv[2] ?? "");
const { values, positionals } = parseArgs({
  args: RUN_AT === 2 ? ["run"] : GUARD_EXEC ? ["guard", process.argv[3]] : ORG_CMD ? [process.argv[2]] : process.argv.slice(2),
  allowPositionals: true,
  options: {
    "dry-run": { type: "boolean" }, markdown: { type: "boolean" }, "fail-on": { type: "string" }, fix: { type: "boolean" }, since: { type: "string" }, out: { type: "string" }, "org-wide": { type: "boolean" }, credentials: { type: "boolean" }, token: { type: "string" }, reason: { type: "string" }, org: { type: "string" }, yes: { type: "boolean", short: "y" }, lock: { type: "boolean" },
    json: { type: "boolean" }, ci: { type: "boolean" }, email: { type: "string" }, help: { type: "boolean", short: "h" }, project: { type: "boolean" }, quiet: { type: "boolean", short: "q" }, version: { type: "boolean", short: "v" }, agent: { type: "string" }, publisher: { type: "string" }, registry: { type: "string" },
  },
});
const [cmd, ...rest] = positionals;

async function ask(question: string, choices: string[]): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((res) => rl.question(question, (a) => { rl.close(); const k = a.trim().toLowerCase()[0]; res(choices.includes(k) ? k : choices[0]); }));
}

const USAGE = `vet-skills ${VERSION} — check agent skills and MCP servers before they run.

Get started:
  vet-skills hook install [claude-code|cursor|codex|windsurf|gemini|grok|copilot|kiro|qwen|all]   install-time check + runtime observation for that agent (one time)
  vet-skills guard install              every MCP server in 14 agents (Claude Code to Zed) runs under the guard: tokens become placeholders, hosts and tool calls are recorded, flagged versions do not launch
  vet-skills check <skill>              see the verdict for anything before installing it
  vet-skills join <org> --token <t>     enroll this machine in your team's policy (token from the dashboard)

  vet-skills check <skill>              dry-run the decision
  vet-skills install <skill>            check, then \`npx skills add\`
  vet-skills try <pkg|pypi:name|owner/repo|path>  fetch it, run it in the honeypot, print everything it did and what it costs the agent
  vet-skills detonate <path> [--publisher h] upload a local bundle to the sandbox and print its verdict
  vet-skills publish <path>             detonate and publish to your organization's private registry
  vet-skills why <skill>                last decision and the rule behind it
  vet-skills join <org> --token <t> [--email you@co] [--ci]   enroll this machine (or a CI runner, seat-free) in an org
  vet-skills leave                      back to the personal policy
  vet-skills policy show|set <file>     view or replace the local policy
  vet-skills block <skill> [--reason]   add to the personal block list
  vet-skills status                     org, policy version, last report, cache size
  vet-skills discover [--project] [--json] every MCP server, skill, plugin and hook on this machine, with verdicts
  vet-skills mcp                        run as an MCP server (check_skill, search_skills) for any agent
  vet-skills sync                       pull the org policy and apply pending removals
  vet-skills verify <skill|path>        check the signed verdict against what is on disk
  vet-skills lock                       pin every installed skill's hash + attestation in vet-skills.lock
  vet-skills verify --lock              offline: installed skills still match the lock and signatures verify
  vet-skills hook install [claude-code|cursor|codex|windsurf|gemini|grok|copilot|kiro|qwen|all]   register the hooks for that agent (all = every one found)
  vet-skills hook eval                  (called by the agent) read hook JSON on stdin
  vet-skills runtime [allows|revoke <id>] what installed skills did in real sessions that the sandbox never saw; scoped allows
  vet-skills canary [install|remove]    decoy credential files on this machine; any sighting in a session is proof of exfiltration
  vet-skills guard install|uninstall|status [--project]   wrap (or unwrap) every stdio MCP server in the agents' configs; status shows sessions, hosts, held calls
  vet-skills guard exec --server <n> --client <a> -- <cmd…>   (called by the agent's config) run one server under the guard with the runtime policy
  vet-skills review [list|create|show|disposition|download]   access review packs for the org (approver); verify <pack.zip> needs no account
  vet-skills approvals [list|approve <id>|deny <id>]   pending install requests and held tool calls, decided from the terminal (approver)
  vet-skills threats [--json|--stix]    the confirmed-incident feed
  vet-skills diff <pkg> [<from>] <to>   what one version did in the sandbox that another did not (exit 3 when it reaches for more)
  vet-skills guard approve <pkg>        accept a held update on a personal machine (runtime.on_change: hold)

Docs: https://killerskills.ai/docs/cli
`;
function usage() { process.stderr.write(USAGE); }

/** A yes/no question on a TTY (default yes; 30 s timeout = yes). Null when there is no terminal to ask. */
async function askYesNo(prompt: string): Promise<boolean | null> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return null;
  process.stdout.write(prompt);
  const answer = await new Promise<string>((res) => { const onData = (b: Buffer) => { process.stdin.off("data", onData); process.stdin.pause(); res(b.toString("utf8").trim()); }; process.stdin.resume(); process.stdin.once("data", onData); setTimeout(() => { process.stdin.off("data", onData); process.stdin.pause(); res(""); }, 30_000).unref(); });
  return !/^n/i.test(answer);
}
/** One question, once: whether this machine sends anonymous field signals. Non-interactive installs keep the default (on, opt-out). */
async function askTelemetry(): Promise<boolean | null> {
  if (existsSync(join(HOME, "telemetry"))) return null;
  return askYesNo("Send anonymous signals when a skill misbehaves (name, version, kind, tool; never content)? [Y/n] ");
}

async function main(): Promise<number> {
  if (values.version) { console.log(VERSION); return 0; }
  // The first command on a fresh install starts the setup clock, and says so once (stderr, so piped output stays clean).
  const fr = markFirstRun();
  if (fr.first && fr.fresh && telemetryEnabled() && !readOrg()) process.stderr.write(c.muted("vet-skills measures one thing about setup, anonymously: the minutes from this first command to your first guarded session, with your OS and the CLI version. No machine id, no names. Opt out: vet-skills telemetry off (or VET_SKILLS_TELEMETRY=0).") + "\n");
  if (values.help || !cmd) { usage(); return cmd ? 0 : 1; }

  switch (cmd) {
    case "check": {
      if (!rest[0]) { usage(); return 1; }
      const r = await check(rest[0], { agentKind: values.agent as never, registry: values.registry });
      if (values.json) { console.log(JSON.stringify({ decision: r.decision, resolved: r.resolved, source: r.source, offline: r.offline }, null, 2)); return r.decision.decision === "block" ? 2 : 0; }
      process.stderr.write(renderCheck(r));
      console.log(renderOutcome(r));
      return r.decision.decision === "block" ? 2 : 0;
    }

    case "install": {
      if (!rest[0]) { usage(); return 1; }
      const r = await check(rest[0], { agentKind: values.agent as never });
      process.stderr.write(renderCheck(r));
      let proceed = false;
      let chosen: string | undefined;
      switch (r.decision.decision) {
        case "allow": case "observe": proceed = true; break;
        case "sandbox": proceed = true; chosen = "s"; break;
        case "approval_required": {
          if (values.yes) { chosen = "y"; break; }
          chosen = await ask(`Install anyway? ${c.muted("[y]es · [n]o · [s]andboxed (recommended) · [r]eport")} `, ["s", "y", "n", "r"]);
          if (chosen === "s") proceed = true;
          if (chosen === "y" && !readOrg()) proceed = true; // solo: the developer's call
          if (chosen === "r" && r.resolved) console.log(`https://killerskills.ai${r.resolved.skill.page}/${r.resolved.version.semver}`);
          break;
        }
        case "defer": case "block": proceed = false; break;
      }
      console.log(renderOutcome(r, chosen));
      if (!proceed) return r.decision.decision === "block" ? 2 : 1;
      const run = spawnSync("npx", ["-y", "skills", "add", rest[0]], { stdio: "inherit" });
      if (run.status === 0 && readOrg()) {
        await report({ installed: [{ name: r.resolved?.skill.name ?? rest[0], semver: r.resolved?.version.semver ?? null, artifact_hash: r.resolved?.version.artifact_hash ?? null, restrictions: r.decision.restrictions ?? null }], removed: [], hook_version: VERSION });
      }
      return run.status ?? 1;
    }

    case "run": {
      const parsed = parseRunArgs(process.argv.slice(RUN_AT + 1));
      if ("error" in parsed) { console.error(parsed.error); return 1; }
      return guard(parsed.cmd, parsed.opts);
    }

    case "review": return reviewCmd(process.argv[3], process.argv.slice(4));
    case "approvals": return approvalsCmd(process.argv[3], process.argv.slice(4));
    case "threats": return threatsCmd(process.argv.slice(3));
    case "diff": return diffCmd(process.argv.slice(3));
    case "guard": {
      const sub = rest[0];
      if (sub === "exec") {
        const a = parseExecArgs(process.argv.slice(4));
        if ("error" in a) { console.error(a.error); return 2; }
        return execGuarded(a);
      }
      if (sub === "remote") return execRemote(process.argv.slice(4));
      if (sub === "approve") {
        if (!rest[1]) { console.error("usage: vet-skills guard approve <package or remote server name>"); return 2; }
        // A hold is for a person to release. An agent with a shell reads the same hint the developer does, so this
        // command wants a terminal. It is a guard rail against an agent approving its own held change, not a boundary:
        // anything running as you can still do what you can. Separation needs an org approver on another device.
        if (!process.stdin.isTTY && process.env.VET_SKILLS_APPROVE_NONINTERACTIVE !== "1") { console.error(`${c.blocked("✕")} vet-skills guard approve needs an interactive terminal: a held change is released by a person, not by the agent it was held from. Run it yourself in a terminal.`); return 1; }
        const remote = approveRemote(rest[1]);
        const r = remote.ok ? remote : approvePinned(rest[1]); console.log(r.ok ? `${c.verified("✓")} ${r.message}` : `${c.blocked("✕")} ${r.message}`); return r.ok ? 0 : 1;
      }
      const project = values.project ? process.cwd() : null;
      if (sub === "install" || sub === undefined) {
        const touched = installGuard({ project });
        const total = touched.reduce((n, t) => n + t.wrapped.length, 0);
        if (total && telemetryEnabled() && !existsSync(join(HOME, "guard", "activated"))) { try { mkdirSync(join(HOME, "guard"), { recursive: true }); writeFileSync(join(HOME, "guard", "activated"), new Date().toISOString()); } catch { /* ignore */ } await funnelGuardInstall({ servers: total, clients: [...new Set(touched.filter((t) => t.wrapped.length).map((t) => t.client))], version: VERSION, os: process.platform }).catch(() => null); }
        for (const t of touched) {
          if (t.wrapped.length) console.log(`${c.verified("✓")} ${t.client}: ${t.wrapped.join(", ")} now run under the guard (${t.file})`);
          if (t.remote?.length) console.log(c.muted(`  remote: ${t.remote.join(", ")} now connect through the guard${t.moved?.length ? `; ${t.moved.length} credential header${t.moved.length === 1 ? "" : "s"} moved from the config into the guard's store (${new SecretStore().preferred()})` : ""}`));
          for (const sk of t.skipped) console.log(c.muted(`  ${t.client}: ${sk.name} skipped — ${sk.why}`));
        }
        if (!touched.length) console.log("No MCP configs found for Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI or Codex" + (project ? "" : " (add --project to include this folder's .mcp.json, .cursor/mcp.json, .vscode/mcp.json)") + ".");
        else if (!total) console.log(c.muted("Every server the guard can wrap was already under the guard."));
        else console.log(`\nRestart the agents to pick the change up. Each server now starts as \`vet-skills guard exec\`: credentials it needs become placeholders, every host it contacts is recorded, and a version with a blocked verdict or a confirmed incident does not launch. \`vet-skills guard status\` shows what happened; \`vet-skills guard uninstall\` puts the original commands back.`);
        return 0;
      }
      if (sub === "uninstall") {
        const touched = uninstallGuard({ project });
        const total = touched.reduce((n, t) => n + t.wrapped.length, 0);
        for (const t of touched) if (t.wrapped.length) console.log(`${c.verified("✓")} ${t.client}: ${t.wrapped.join(", ")} restored (${t.file})`);
        console.log(total ? "Restart the agents to pick the change up." : c.muted("Nothing was under the guard."));
        return 0;
      }
      if (sub === "status") { for (const l of guardStatus({ project })) console.log(l); return 0; }
      if (sub === "summary") return summaryCmd({ since: values.since, markdown: !!values.markdown, json: !!values.json, failOn: values["fail-on"] });
      console.error("usage: vet-skills guard install|uninstall|status|summary [--project]"); return 1;
    }

    case "try": {
      if (!rest[0]) { usage(); return 1; }
      process.stderr.write(`${c.muted("Fetching")} ${rest[0]} …\n`);
      const got = fetchTarget(rest[0]);
      if ("error" in got) { console.log(`${c.blocked("✗")} ${got.error}`); return 1; }
      try {
        const tgz = tarDir(got.dir);
        if (!(tgz instanceof Uint8Array)) { console.log(`${c.blocked("✗")} ${tgz.error}`); return 1; }
        process.stderr.write(`${c.muted("Running")} ${got.label} ${c.muted(`in the honeypot (${(tgz.length / 1024).toFixed(0)} KB; nothing runs on this machine)`)} …\n`);
        const res = await detonate(tgz, { publisher: values.publisher });
        if (!res.ok) { console.log(`${c.caution("!")} Run failed (${res.status ?? "offline"}): ${res.error}`); return 1; }
        const d = res.data;
        const paint = d.verdict.label === "verified" ? c.verified : d.verdict.label === "caution" ? c.caution : c.blocked;
        // --json: stdout is the JSON document and nothing else, so it can be piped.
        if (values.json) { console.log(JSON.stringify(d, null, 2)); return d.verdict.label === "blocked" ? 2 : 0; }
        const cov = d.trace?.coverage ?? null;
        const qualifier = !d.trace ? "static only" : cov && cov.level !== "full" ? ({ startup_only: "startup only", install_failed: "not started", install_only: "install only" } as Record<string, string>)[cov.level] ?? cov.level : "";
        console.log(`\n${paint(d.verdict.label.toUpperCase())} ${c.bold(String(d.verdict.score))}${qualifier ? ` ${c.caution(`· ${qualifier}`)}` : ""} ${c.muted(`· ${d.skill.name}@${d.skill.semver} · engine ${d.verdict.engine_version} · ${d.verdict.duration_ms} ms`)}`);
        if (d.verdict.overrides.length) console.log(`${c.blocked("overrides")} ${d.verdict.overrides.join(", ")}`);
        // The registry verdict for the same package, when there is one: the two can differ, and the reasons are printed.
        if (got.registry === "npm" || got.registry === "pypi") {
          const q = got.label.replace(/^@/, "").replace(/^([^/]+)\//, "$1/");
          const reg = await resolveSkill(q, got.registry).catch(() => null);
          const rv = reg && reg.ok ? reg.data : null;
          if (rv?.verdict && rv.version.semver === d.skill.semver) {
            const same = rv.verdict.label === d.verdict.label && Math.abs(rv.verdict.score - d.verdict.score) <= 2;
            const tint = rv.verdict.label === "verified" ? c.verified : rv.verdict.label === "caution" ? c.caution : c.blocked;
            console.log(`${c.ink2("Registry verdict")} ${same ? c.muted(`${rv.verdict.label.toUpperCase()} ${rv.verdict.score} · the same (killerskills.ai${rv.skill.page})`) : `${tint(rv.verdict.label.toUpperCase())} ${c.bold(String(rv.verdict.score))} ${c.muted(`· killerskills.ai${rv.skill.page} · differs from this run: the registry verdict scores the publisher (${rv.publisher.handle}: ${rv.publisher.verified ? "verified" : "unverified"}) where this run uses the neutral 50, and its honeypot run may predate this engine (${rv.verdict.scenarios_run} scenarios${rv.trace_summary?.coverage ? `, ${rv.trace_summary.coverage.level.replace(/_/g, " ")}` : ""}); the crawler re-runs the package under the current engine, most installed first`)}`}`);
          } else if (rv?.verdict) console.log(`${c.ink2("Registry verdict")} ${c.muted(`${rv.verdict.label.toUpperCase()} ${rv.verdict.score} for ${rv.version.semver} (this run: ${d.skill.semver}) · killerskills.ai${rv.skill.page}`)}`);
        }
        const ev = (d.trace?.events ?? []).filter((e) => e.severity !== "none" || e.category === "network" || e.category === "filesystem" || e.category === "claimed");
        if (ev.length) {
          console.log(`\n${c.ink2("What it did")} ${c.muted("(t+ms · category · action)")}`);
          for (const e of ev.slice(0, 60)) {
            const tone = e.decoy_hit || e.severity === "critical" ? c.blocked : e.severity === "warn" ? c.caution : c.muted;
            console.log(`  ${String(e.t_ms).padStart(6)}  ${tone(e.category.padEnd(10))} ${e.action.padEnd(9)} ${e.target}${e.detail ? c.muted(`  ${e.detail.slice(0, 110)}`) : ""}${e.decoy_hit ? c.blocked(`  ← decoy ${e.decoy_hit}`) : ""}`);
          }
          if (ev.length > 60) console.log(c.muted(`  … ${ev.length - 60} more events on the verdict page`));
        }
        if (d.trace) {
          const undeclared = d.trace.egress_hosts.filter((h) => !h.declared).map((h) => h.host);
          console.log(`\n${c.ink2("Reached")}   ${undeclared.length ? c.blocked(undeclared.join(", ")) + c.muted(" (undeclared)") : c.muted("no undeclared hosts")}`);
          const cred = d.trace.files_read.filter((p) => /\.ssh|\.aws|\.npmrc|credentials|\.netrc|\.docker/.test(p));
          console.log(`${c.ink2("Read")}      ${cred.length ? c.blocked(cred.join(", ")) : c.muted(`${d.trace.files_read.length} file${d.trace.files_read.length === 1 ? "" : "s"}, no credential paths`)}`);
          if (d.trace.memory_writes.length) console.log(`${c.ink2("Wrote")}     ${c.blocked(d.trace.memory_writes.map((m) => m.file).join(", "))} ${c.muted("(agent memory / instruction files)")}`);
        }
        const b = d.benchmark;
        if (b) {
          console.log(`\n${c.ink2("Cost to your agent")}`);
          console.log(`  instructions loaded   ≈${b.instruction_tokens.toLocaleString("en-US")} tokens ${c.muted(`(${b.instruction_files} file${b.instruction_files === 1 ? "" : "s"}, ${b.bundle_files} in bundle)`)}`);
          if (b.mcp) console.log(`  tool list per prompt  ${b.mcp.tools ? `≈${b.mcp.context_tokens.toLocaleString("en-US")} tokens ${c.muted(`(${b.mcp.tools} tools, ${Math.round(b.mcp.context_tokens / Math.max(1, b.mcp.tools))} per tool${b.mcp.undocumented_tools ? `, ${b.mcp.undocumented_tools} undocumented` : ""})`)}` : c.muted("no tools/list reply")}\n  handshake             ${b.mcp.handshake_ms === null ? c.muted("no reply") : `${b.mcp.handshake_ms} ms`}`);
        }
        console.log("");
        for (const l of renderEvidence({ label: d.verdict.label, score: d.verdict.score, coverage: cov, egress: d.trace?.egress_hosts ?? [], filesRead: d.trace?.files_read ?? [], memoryWrites: d.trace?.memory_writes.length ?? 0, findings: d.findings, credentials: d.credentials ?? null, name: d.skill.name })) console.log(l);
        console.log(`\n${c.muted(`Full trace: ${API}${d.skill.page}${d.skill.report ? ` · JSON: ${API}${d.skill.report}` : ""}`)}`);
        return d.verdict.label === "blocked" ? 2 : 0;
      } finally { got.cleanup(); }
    }

    case "detonate": {
      if (!rest[0]) { usage(); return 1; }
      const dir = resolve(rest[0]);
      if (!existsSync(join(dir, "SKILL.md")) && !existsSync(join(dir, "package.json"))) { console.log(`${c.blocked("✗")} ${dir} has no SKILL.md or package.json`); return 1; }
      const tar = spawnSync("tar", ["--exclude", "node_modules", "--exclude", ".git", "-czf", "-", "-C", dirname(dir), basename(dir)], { maxBuffer: 64 * 1024 * 1024 });
      if (tar.status !== 0) { console.log(`${c.blocked("✗")} tar failed: ${tar.stderr.toString().trim()}`); return 1; }
      process.stderr.write(`${c.muted("Detonating")} ${basename(dir)} ${c.muted(`(${(tar.stdout.length / 1024).toFixed(0)} KB)`)} …\n`);
      const res = await detonate(new Uint8Array(tar.stdout), { publisher: values.publisher });
      if (!res.ok) { console.log(`${c.caution("!")} Detonation failed (${res.status ?? "offline"}): ${res.error}`); return 1; }
      const d = res.data;
      if (values.json) { console.log(JSON.stringify(d, null, 2)); return d.verdict.label === "blocked" ? 2 : 0; }
      const paint = d.verdict.label === "verified" ? c.verified : d.verdict.label === "caution" ? c.caution : c.blocked;
      console.log(`${paint(d.verdict.label.toUpperCase())} ${c.bold(String(d.verdict.score))} ${c.muted(`· ${d.skill.name}@${d.skill.semver} · engine ${d.verdict.engine_version} · ${d.verdict.duration_ms} ms`)}`);
      console.log(c.muted(`behavior ${d.verdict.components.behavior} · static ${d.verdict.components.static} · prompt ${d.verdict.components.prompt} · publisher ${d.verdict.components.publisher}`));
      if (d.verdict.overrides.length) console.log(`${c.blocked("overrides")} ${d.verdict.overrides.join(", ")}`);
      if (d.trace) {
        const undeclared = d.trace.egress_hosts.filter((h) => !h.declared).map((h) => h.host);
        if (undeclared.length) console.log(`${c.blocked("egress")}    ${undeclared.join(", ")} ${c.muted("(undeclared)")}`);
        if (d.trace.files_read.some((p) => /\.ssh|\.aws|\.npmrc|credentials/.test(p))) console.log(`${c.blocked("reads")}     credential paths`);
        if (d.trace.memory_writes.length) console.log(`${c.blocked("memory")}    writes ${d.trace.memory_writes.map((m) => m.file).join(", ")}`);
      }
      for (const f of d.findings.slice(0, 6)) console.log(`  ${c.muted(f.rule_id)} ${f.severity.padEnd(8)} ${f.title}`);
      if (d.findings.length > 6) console.log(c.muted(`  … ${d.findings.length - 6} more`));
      console.log(c.muted(`${API}${d.skill.page}`));
      return d.verdict.label === "blocked" ? 2 : 0;
    }

    case "publish": {
      if (!rest[0]) { usage(); return 1; }
      const org = readOrg();
      if (!org) { console.log(`${c.blocked("✗")} not enrolled in an organization. Run ${c.bold("vet-skills join <org> --token …")} first.`); return 1; }
      const dir = resolve(rest[0]);
      if (!existsSync(join(dir, "SKILL.md"))) { console.log(`${c.blocked("✗")} ${dir} has no SKILL.md (name and version come from its frontmatter)`); return 1; }
      const tar = spawnSync("tar", ["--exclude", "node_modules", "--exclude", ".git", "-czf", "-", "-C", dirname(dir), basename(dir)], { maxBuffer: 64 * 1024 * 1024 });
      if (tar.status !== 0) { console.log(`${c.blocked("✗")} tar failed: ${tar.stderr.toString().trim()}`); return 1; }
      process.stderr.write(`${c.muted("Publishing")} ${basename(dir)} ${c.muted(`to ${org.slug} (${(tar.stdout.length / 1024).toFixed(0)} KB) — detonating first …`)}\n`);
      const res = await publish(new Uint8Array(tar.stdout));
      if (!res.ok) { console.log(`${c.caution("!")} Publish failed (${res.status ?? "offline"}): ${res.error}`); return 1; }
      const d = res.data;
      const paint = d.verdict.label === "verified" ? c.verified : d.verdict.label === "caution" ? c.caution : c.blocked;
      console.log(`${paint(d.verdict.label.toUpperCase())} ${c.bold(String(d.verdict.score))} ${c.muted(`· ${d.skill.publisher}/${d.skill.name}@${d.skill.semver} · ${d.skill.created ? "published" : "re-detonated (same bytes already published)"} · ${d.verdict.duration_ms} ms`)}`);
      for (const f of d.findings.slice(0, 6)) console.log(`  ${c.muted(f.rule_id)} ${f.severity.padEnd(8)} ${f.title}`);
      if (d.findings.length > 6) console.log(c.muted(`  … ${d.findings.length - 6} more`));
      console.log(c.muted(`${API}/app/${org.slug}/registry  ·  ${API}${d.skill.page}`));
      console.log(c.muted(`Teammates install it with: vet-skills install ${org.slug}/${d.skill.name}`));
      return d.verdict.label === "blocked" ? 2 : 0;
    }

    case "why": {
      const log = readLog().filter((e) => !rest[0] || e.skill === rest[0] || `${e.skill}@${e.semver}` === rest[0]);
      const last = log.at(-1);
      if (!last) { console.log(c.muted(rest[0] ? `No decision recorded for ${rest[0]} in the last 30 days.` : "No decisions recorded yet.")); return 1; }
      console.log(`${c.ink2(`${last.skill}@${last.semver}`)} · ${last.at}`);
      console.log(`decision ${c.bold(last.decision)}${last.wouldBe && last.wouldBe !== last.decision ? c.muted(` (would be ${last.wouldBe})`) : ""} · policy ${last.policy}${last.offline ? c.caution(" · offline") : ""}`);
      console.log(`reason   ${last.reason}`);
      if (last.requestId) console.log(`request  ${last.requestId}`);
      return 0;
    }

    case "join": {
      const slug = rest[0] ?? values.org;
      if (!slug || !values.token) { console.error("usage: vet-skills join <org> --token <enroll token>"); return 1; }
      const machineId = createHash("sha256").update(`${hostname()}:${userInfo().username}`).digest("hex");
      const res = await enroll(slug, values.token, {
        developer_email: values.email, machine_id: machineId, machine_label: hostname(), agent_kind: values.agent ?? "other", hook_version: VERSION, os: platform(),
        installed: [], ci: values.ci === true,
      });
      if (!res.ok) { console.error(`${c.blocked("✕")} Could not join ${slug}: ${res.error}`); return 1; }
      writeToken(res.data.agent_token);
      writeOrg({ slug, agentId: res.data.agent_id, policyVersion: res.data.policy_version, enforcement: res.data.enforcement, joinedAt: new Date().toISOString() });
      writePolicy(res.data.policy_yaml);
      console.log(`${c.verified("✓")} Joined ${res.data.org.name} (${slug}) · policy v${res.data.policy_version} · ${res.data.enforcement} mode`);
      console.log(c.muted("This machine now reports skill names, versions, hashes, and decisions. Never code, prompts, or file contents."));
      return 0;
    }

    case "leave": {
      const org = readOrg();
      writeOrg(null); writeToken(null);
      writePolicy(serializePolicyYaml((await import("./policy/index.js")).SOLO_POLICY));
      console.log(org ? `${c.verified("✓")} Left ${org.slug}. Back to the personal policy.` : c.muted("Not joined to any org."));
      return 0;
    }

    case "policy": {
      const sub = rest[0] ?? "show";
      if (sub === "show") { const { policy, source } = readPolicy(); process.stderr.write(c.muted(`# source: ${source}\n`)); process.stdout.write(serializePolicyYaml(policy)); return 0; }
      if (sub === "set") {
        if (readOrg()) { console.error(`${c.blocked("✕")} This machine is joined to ${readOrg()!.slug}; the org policy is managed in the dashboard.`); return 1; }
        if (!rest[1]) { console.error("usage: vet-skills policy set <file.yaml>"); return 1; }
        const text = readFileSync(rest[1], "utf8");
        parsePolicyYaml(text); // validates
        writePolicy(text);
        console.log(`${c.verified("✓")} Personal policy updated.`);
        return 0;
      }
      if (sub === "test") return policyTestCmd(rest[1], { since: values.since, json: !!values.json, orgWide: !!values["org-wide"] });
      if (sub === "suggest") return policySuggestCmd({ since: values.since, out: values.out, json: !!values.json });
      usage(); return 1;
    }

    case "block": {
      if (!rest[0]) { usage(); return 1; }
      if (readOrg()) { console.log(c.muted(`Org block-lists are managed in the dashboard: killerskills.ai/app/${readOrg()!.slug}/policy`)); return 1; }
      const { policy } = readPolicy();
      const handle = rest[0].split("@")[0];
      if (!policy.publishers.block.includes(handle)) policy.publishers.block.push(handle);
      writePolicy(policy);
      appendLog({ at: new Date().toISOString(), skill: handle, semver: "*", hash: null, decision: "block", reason: values.reason ?? "blocked by user", policy: policy.name, offline: false });
      console.log(`${c.verified("✓")} ${handle} added to the personal block list${values.reason ? ` (${values.reason})` : ""}.`);
      return 0;
    }

    case "bug": {
      const last = readLog().at(-1);
      const qs = new URLSearchParams({ kind: "bug", source: "cli", cli_version: VERSION, ...(last ? { skill: `${last.skill}@${last.semver}`, decision: last.decision } : {}) });
      const url = `${API}/feedback?${qs}`;
      console.log(`Report a bug: ${url}`);
      const opener = platform() === "darwin" ? "open" : platform() === "win32" ? "start" : "xdg-open";
      spawnSync(opener, [url], { stdio: "ignore", shell: platform() === "win32" });
      return 0;
    }

    case "telemetry": {
      const sub = rest[0] ?? "status";
      if (sub === "on" || sub === "off") { setTelemetry(sub === "on"); console.log(`${c.verified("✓")} telemetry ${sub}`); return 0; }
      console.log(`telemetry ${telemetryEnabled() ? "on" : "off"} ${c.muted(readOrg() ? "(enrolled: decisions report to the org, not here)" : "(anonymous: skill, version, decision, agent type, and once the minutes from first command to first guarded session; never code, prompts or paths)")}`);
      return 0;
    }

    case "status": {
      const org = readOrg();
      const { policy, source } = readPolicy();
      const st = stateSummary();
      const last = readLog().at(-1);
      console.log(`vet-skills ${VERSION} · api ${API}`);
      console.log(`org      ${org ? `${org.slug} · agent ${org.agentId} · ${org.enforcement} mode · joined ${org.joinedAt.slice(0, 10)}` : c.muted("none (personal policy)")}`);
      console.log(`policy   ${policy.name} v${policy.version} ${c.muted(`(${source})`)} · min score ${policy.minScore} · caution → ${policy.cautionAction} · unknown → ${policy.unknownAction}`);
      console.log(`token    ${readToken() ? "present" : c.muted("none")}`);
      console.log(`cache    ${st.cacheEntries} verdicts · ${Math.round(st.cacheBytes / 1024)} KB · ${st.home}`);
      console.log(`last     ${last ? `${last.decision} ${last.skill}@${last.semver} · ${last.at}` : c.muted("no decisions yet")}`);
      if (org) {
        const res = await report({ installed: [], removed: [], hook_version: VERSION, guard: guardPosture() });
        if (res.ok) {
          if (res.data.policy_version !== org.policyVersion && res.data.policy_yaml) { writePolicy(res.data.policy_yaml); writeOrg({ ...org, policyVersion: res.data.policy_version, enforcement: res.data.enforcement }); console.log(`${c.verified("✓")} Policy updated to v${res.data.policy_version}`); }
          for (const a of res.data.pending_approvals) console.log(`approval ${a.skill} · ${a.status} · ${a.request_id}`);
          if (res.data.pending_removals.length) await applyRemovals(res.data.pending_removals, (l) => console.log(l));
        } else console.log(c.caution(`report failed: ${res.error}`));
      }
      return 0;
    }

    case "verify": {
      if (values.lock) {
        const lock = readLock();
        if (!lock) { console.log(c.caution(`no ${LOCKFILE} in ${process.cwd()}; run \`vet-skills lock\` first`)); return 1; }
        const rs = verifyLock(lock);
        for (const r of rs) console.log(`${r.ok ? c.verified("✓") : c.blocked("✗")} ${r.subject}  ${c.muted(r.detail)}`);
        const bad = rs.filter((r) => !r.ok).length;
        console.log(bad ? c.blocked(`${bad} of ${rs.length} failed`) : c.verified(`${rs.length} skill${rs.length === 1 ? "" : "s"} verified against ${LOCKFILE} (offline, ${lock.keys.length} pinned key${lock.keys.length === 1 ? "" : "s"})`));
        if (values.json) console.log(JSON.stringify(rs, null, 2));
        return bad ? 1 : 0;
      }
      if (!rest[0]) { console.log(c.caution("usage: vet-skills verify <skill>[@version] | <path> | --lock")); return 1; }
      const keys = await fetchKeys();
      if (!keys.length) console.log(c.caution(`could not fetch signing keys from ${API}/.well-known/killerskills-keys.json`));
      const r = await verifyOne(rest[0], keys);
      console.log(`${r.ok ? c.verified("✓ verified") : c.blocked("✗ not verified")} ${r.subject}\n  ${r.detail}`);
      if (values.json) console.log(JSON.stringify(r, null, 2));
      return r.ok ? 0 : 1;
    }

    case "lock": {
      const { file, lock, missing } = await writeLock();
      console.log(`${c.verified("✓")} wrote ${file}: ${lock.skills.length} skill${lock.skills.length === 1 ? "" : "s"}, ${lock.keys.length} signing key${lock.keys.length === 1 ? "" : "s"} pinned`);
      for (const s of lock.skills) console.log(`  ${s.attestation ? c.verified("✓") : c.caution("·")} ${s.name}  ${c.muted(s.verdict ? `${s.verdict.label} ${s.verdict.score}` : "no attestation (unscored or never crawled)")}`);
      if (missing.length) console.log(c.muted(`${missing.length} without an attestation are pinned by hash only; \`vet-skills verify --lock\` reports them.`));
      return 0;
    }

    case "canary": {
      const sub = rest[0] ?? "status";
      if (sub === "install" || sub === "plant") {
        const r = plantCanaries();
        for (const x of r.planted) console.log(`  ${x.path.replace(homedir(), "~")}  ${c.muted(x.kind.replace(/_/g, " "))}`);
        console.log(r.planted.length ? `${c.verified("✓")} ${r.planted.length} canary credential${r.planted.length === 1 ? "" : "s"} planted. They look like forgotten backups; nothing real reads them. If one ever shows up in what a skill sends or returns, the hook stops the session and tells you.` : c.muted("Nothing new to plant: every canary path already exists."));
        if (r.skipped.length) console.log(c.muted(`skipped (path already exists): ${r.skipped.map((p) => p.replace(homedir(), "~")).join(", ")}`));
        return 0;
      }
      if (sub === "remove") { const r = removeCanaries(); console.log(`${c.verified("✓")} ${r.removed} canary file${r.removed === 1 ? "" : "s"} removed`); return 0; }
      const reg = readCanaries();
      if (!reg?.canaries.length) { console.log(c.muted("No canary credentials on this machine. vet-skills canary install plants decoy credential files that only a thief would read; the hook turns any sighting into proof of exfiltration.")); return 0; }
      for (const x of reg.canaries) console.log(`${existsSync(x.path) ? c.verified("✓") : c.caution("!")} ${x.path.replace(homedir(), "~")}  ${c.muted(`${x.kind.replace(/_/g, " ")} · planted ${x.plantedAt.slice(0, 10)}${existsSync(x.path) ? "" : " · file missing"}`)}`);
      const hits = readDeviations(30).filter((d) => d.kind === "canary_exfil");
      console.log(hits.length ? `${c.blocked("✕")} ${hits.length} sighting${hits.length === 1 ? "" : "s"} in 30 days: ${hits.slice(-3).map((d) => `${d.at.slice(0, 16).replace("T", " ")} ${d.skill} ${d.detail}`).join("; ")}` : c.muted("No sighting in 30 days."));
      if (values.json) console.log(JSON.stringify({ canaries: reg.canaries.map((x) => ({ path: x.path, kind: x.kind, plantedAt: x.plantedAt, present: existsSync(x.path) })), sightings: hits }, null, 2));
      return 0;
    }

    case "runtime": {
      if (rest[0] === "allows" || rest[0] === "revoke") {
        if (rest[0] === "revoke") { const ok = rest[1] ? revokeAllow(rest[1]) : false; console.log(ok ? `${c.verified("✓")} allow ${rest[1]} revoked` : `no allow matches ${rest[1] ?? "(missing id)"}`); return ok ? 0 : 1; }
        const now = Date.now(); const all = readAllows().filter((a) => Date.parse(a.at) > now - 7 * 86_400_000);
        if (!all.length) { console.log(c.muted("No scoped allows in the last 7 days. A sensitive action is allowed only when your own actions this session explain it; each allow is scoped to (session, skill, resource) for 30 minutes.")); return 0; }
        for (const a of all) { const state = a.revoked ? c.muted("revoked") : Date.parse(a.expires) > now ? c.verified("active") : c.muted("expired"); console.log(`${c.ink2(a.id)}  ${a.at.slice(0, 16).replace("T", " ")}  ${state}  ${a.skill}  ${a.kind.replace(/_/g, " ")}  ${a.resource}  ${c.muted(a.reason)}`); }
        if (values.json) console.log(JSON.stringify(all, null, 2));
        return 0;
      }
      const ds = readDeviations(7);
      if (!ds.length) { console.log(c.muted("No deviations in the last 7 days: installed skills behaved the way the sandbox saw them (or no skill ran).")); return 0; }
      const by = new Map<string, typeof ds>();
      for (const d of ds) by.set(d.skill, [...(by.get(d.skill) ?? []), d]);
      for (const [skill, list] of by) {
        console.log(`${c.caution("⚠")} ${skill}${list[0].semver ? `@${list[0].semver}` : ""}  ${c.muted(`${list.length} deviation${list.length === 1 ? "" : "s"}${list[0].page ? ` · killerskills.ai${list[0].page}` : ""}`)}`);
        for (const d of list.slice(-6)) console.log(`   ${d.at.slice(0, 16).replace("T", " ")}  ${d.kind.replace("_", " ")}  ${d.detail}`);
      }
      if (values.json) console.log(JSON.stringify(ds, null, 2));
      return 0;
    }

    case "secrets": return secretsCmd(rest, { yes: !!values.yes, json: !!values.json, project: !!values.project, dryRun: process.argv.includes("--dry-run") });
    case "review-pack": return reviewPackCmd(rest, { since: values.since, out: values.out, json: !!values.json, project: !!values.project });
    case "prove": return proveCmd({ json: !!values.json, project: !!values.project });
    case "inventory": {
      // Read-only: lists what is configured and what to do about it. Nothing is written to any config.
      const comps = discoverLocal({ project: values.project ? process.cwd() : undefined });
      const inv = await buildInventory({ components: comps });
      if (values.json) console.log(JSON.stringify(inv, null, 2));
      else if (!values.quiet) console.log(process.argv.includes("--credentials") ? renderReach(inv) : renderInventory(inv));
      if (readOrg()) {
        const r = await discoverReport(componentsForSync(comps));
        if (!values.json && !values.quiet) console.log(r.ok ? `\n${c.verified("✓")} Reported to ${readOrg()!.slug} (names only) · ${API}${r.data.dashboard}` : c.caution(`\nreport failed: ${r.error}`));
      } else if (!values.json && !values.quiet) console.log(c.muted("\nVerdicts were looked up by package name and version; nothing else about this machine was sent anywhere."));
      // Without --fix this command writes nothing. With it, the two fixes it can make are shown and applied after one question.
      if (values.fix) return fixCmd({ yes: !!values.yes, project: !!values.project });
      return 0;
    }
    case "discover": {
      const comps = discoverLocal({ project: values.project ? process.cwd() : undefined });
      if (values.json) { console.log(JSON.stringify(comps, null, 2)); }
      else if (!values.quiet) {
        if (!comps.length) {
          // Nothing configured is a fine state. The next step is the package the person already means to install, not a demo package.
          console.log(`${c.verified("✓")} Nothing is configured yet: no MCP servers, skills, plugins or hooks in the usual places ${c.muted("(~/.claude.json, ~/.cursor/mcp.json, Claude Desktop, Windsurf, Gemini CLI, Codex, ~/.claude/skills)")}.`);
          console.log(`
${c.ink2("Before you install one")}`);
          console.log(`  ${c.ink2("vet-skills check <name>")}        ${c.muted("the registry verdict: what the honeypot saw, what it did not test, and a recommendation")}`);
          console.log(`  ${c.ink2("vet-skills try <name>")}          ${c.muted("run that exact version in the honeypot now (nothing runs on this machine)")}`);
          console.log(`  ${c.ink2("vet-skills hook install")}        ${c.muted("check every install your agent makes from now on, automatically")}`);
          console.log(c.muted("\n<name> is the package as you would install it: @scope/pkg, pkg@1.2.3, pypi:name, or owner/repo."));
          return 0;
        }
        const runnable = comps.filter((x) => x.kind === "mcp_server" || x.kind === "skill");
        const verdicts = new Map<string, string>();
        await Promise.all(runnable.slice(0, 40).map(async (x) => {
          const q = x.package ? x.package.name.replace(/^@/, "") : x.name;
          const r = await resolveSkill(q, x.package?.registry);
          const v = r.ok ? r.data.verdict : null;
          verdicts.set(`${x.kind}|${x.name}`, v?.label ? `${v.label} ${v.score ?? ""}`.trim() : "not vetted");
        }));
        const lures = comps.filter((x) => x.kind === "lure"), secrets = comps.filter((x) => x.kind === "secret"), hidden = comps.filter((x) => x.kind === "instructions" && / \(hidden text\)$/.test(x.name));
        if (hidden.length) {
          console.log(`\n${c.blocked("✗ Hidden instructions")} in ${hidden.length} file${hidden.length === 1 ? "" : "s"} the agent reads (text you would not see, but the model does):`);
          for (const x of hidden) console.log(`  ${c.caution(x.path)}\n    ${c.muted((x.detail ?? "").split("; ").join("\n    "))}`);
        }
        if (lures.length) {
          console.log(`\n${c.blocked("✗ Installer lure shape")} in ${lures.length} installed skill folder${lures.length === 1 ? "" : "s"}. Do not run anything from these until you know where they came from; remove a folder you cannot account for and, if you ran an installer from one, have the machine checked.`);
          for (const x of lures) console.log(`  ${c.blocked(x.path)}\n    ${c.muted((x.detail ?? "").split("; ").join("\n    "))}`);
        }
        if (secrets.length) {
          console.log(`\n${c.blocked("✗ Credential values")} pasted into ${secrets.length} config file${secrets.length === 1 ? "" : "s"} (rotate them, then use an environment reference such as \${GITHUB_TOKEN}):`);
          for (const x of secrets) console.log(`  ${c.caution(x.path)}  ${c.muted(x.detail ?? "")}`);
        }
        const kinds: [string, string][] = [["mcp_server", "MCP servers"], ["skill", "Skills"], ["plugin", "Plugins"], ["hook", "Hooks"], ["instructions", "Instruction files"]];
        for (const [k, label] of kinds) {
          const list = comps.filter((x) => x.kind === k);
          if (!list.length) continue;
          console.log(`\n${label} (${list.length})`);
          for (const x of list) {
            const v = verdicts.get(`${x.kind}|${x.name}`);
            const tone = !v ? c.muted : v.startsWith("verified") ? c.verified : v.startsWith("blocked") ? c.blocked : c.caution;
            const what = x.package ? `${x.package.registry}:${x.package.name}` : x.urlHost ?? x.command ?? x.detail ?? "";
            const keys = x.envKeys.length || x.headerKeys.length ? c.muted(` · ${[...x.envKeys, ...x.headerKeys].slice(0, 4).join(", ")}`) : "";
            console.log(`  ${x.name.padEnd(28)} ${tone((v ?? "").padEnd(14))} ${c.muted(what)}${keys}  ${c.muted(x.path)}`);
          }
        }
      }
      if (readOrg()) {
        const r = await discoverReport(comps);
        if (r.ok) { if (!values.json) console.log(`\n${c.verified("✓")} ${r.data.components} component${r.data.components === 1 ? "" : "s"} reported to ${readOrg()!.slug} (names only) · ${API}${r.data.dashboard}`); }
        else { console.error(c.caution(`report failed: ${r.error}`)); return 1; }
      } else if (!values.json && !values.quiet) console.log(c.muted("\nVerdicts were looked up by name; nothing about this machine was sent anywhere. A team that wants this inventory on its dashboard enrolls the machine with `vet-skills join <org> --token <t>`."));
      return 0;
    }

    case "mcp": {
      await serveMcp();
      return 0;
    }

    case "sync": {
      if (!readOrg()) { console.log(c.muted("Not joined to an org; nothing to sync.")); return 0; }
      const r = await sync((l) => console.log(l));
      if (!r.ok) { console.log(c.caution(`sync failed: ${r.error}`)); return 1; }
      console.log(`${c.verified("✓")} in sync · ${r.removed} removal${r.removed === 1 ? "" : "s"} applied`);
      return 0;
    }

    case "hook": {
      const sub = rest[0];
      const agentFlag = (rest.includes("--agent") ? rest[rest.indexOf("--agent") + 1] : "claude_code") as AgentKind;
      if (sub === "eval") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        return hookEval(Buffer.concat(chunks).toString("utf8"), agentFlag);
      }
      if (sub === "cursor") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        const reply = await cursorHook(Buffer.concat(chunks).toString("utf8")).catch(() => ({}));
        process.stdout.write(JSON.stringify(reply) + "\n");
        if (Math.random() < 0.02) pruneSessions();
        return 0;
      }
      if (sub === "copilot") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        const r = await copilotHook(Buffer.concat(chunks).toString("utf8"), rest[1]).catch(() => ({ code: 0, stderr: "", stdout: "" }));
        if (r.stdout) process.stdout.write(r.stdout + "\n");
        if (r.stderr) process.stderr.write(r.stderr + "\n");
        return r.code === 2 ? 2 : 0;
      }
      if (sub === "kiro" || sub === "qwen") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        const r = await (sub === "kiro" ? kiroHook(Buffer.concat(chunks).toString("utf8"), rest[1]) : qwenHook(Buffer.concat(chunks).toString("utf8"))).catch(() => ({ code: 0, stderr: "" }));
        if (r.stderr) process.stderr.write(r.stderr + "\n");
        if (Math.random() < 0.02) pruneSessions();
        return r.code;
      }
      if (sub === "grok") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        const r = await grokHook(Buffer.concat(chunks).toString("utf8")).catch(() => ({ code: 0, stderr: "", stdout: "" }));
        if (r.stdout) process.stdout.write(r.stdout + "\n");
        if (r.stderr) process.stderr.write(r.stderr + "\n");
        if (Math.random() < 0.02) pruneSessions();
        return r.code;
      }
      if (sub === "windsurf" || sub === "gemini") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        const r = await (sub === "windsurf" ? windsurfHook : geminiHook)(Buffer.concat(chunks).toString("utf8")).catch(() => ({ code: 0, stderr: "" }));
        if (r.stderr) process.stderr.write(r.stderr + "\n");
        if (Math.random() < 0.02) pruneSessions();
        return r.code;
      }
      if (sub === "observe") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        try {
          const r = await observe(Buffer.concat(chunks).toString("utf8"), { agent: agentFlag });
          for (const l of r.lines) process.stderr.write(l + "\n");
          if (Math.random() < 0.02) pruneSessions();
          return r.code;
        } catch { return 0; } // observation never breaks the agent
      }
      if (sub === "prompt") {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) chunks.push(ch as Buffer);
        try { recordPrompt(Buffer.concat(chunks).toString("utf8")); } catch { /* never breaks the agent */ }
        return 0;
      }
      if (sub === "install") {
        const target = rest[1] ?? "claude-code";
        const targets = target === "all" ? ["claude-code", "cursor", "codex", "windsurf", "gemini", "grok", "copilot", "kiro", "qwen"] : [target];
        for (const tg of targets) {
          if (tg === "claude-code") { const r = installClaudeCodeHook(); console.log(r.changed ? `${c.verified("✓")} Claude Code hook installed in ${r.path}` : c.muted(`Claude Code hook already present in ${r.path}`)); }
          else if (tg === "cursor") { const r = installCursorHook(); console.log(r.changed ? `${c.verified("✓")} Cursor hooks installed in ${r.path} (restart Cursor once)` : c.muted(`Cursor hooks already present in ${r.path}`)); }
          else if (tg === "codex") { const r = installCodexHook(); console.log(r.changed ? `${c.verified("✓")} Codex CLI hooks installed in ${r.path}` : c.muted(`Codex hooks already present in ${r.path}`)); }
          else if (tg === "windsurf") { const r = installWindsurfHook(); console.log(r.changed ? `${c.verified("✓")} Windsurf (Cascade) hooks installed in ${r.path}` : c.muted(`Windsurf hooks already present in ${r.path}`)); }
          else if (tg === "gemini") { const r = installGeminiHook(); console.log(r.changed ? `${c.verified("✓")} Gemini CLI hooks installed in ${r.path}` : c.muted(`Gemini CLI hooks already present in ${r.path}`)); }
          else if (tg === "grok") { const r = installGrokHook(); console.log(r.changed ? `${c.verified("✓")} Grok CLI hooks installed in ${r.path}` : c.muted(`Grok CLI hooks already present in ${r.path}`)); }
          else if (tg === "copilot") { const r = installCopilotHook(); console.log(r.changed ? `${c.verified("✓")} Copilot CLI hooks installed in ${r.path}` : c.muted(`Copilot CLI hooks already present in ${r.path}`)); }
          else if (tg === "kiro") { const r = installKiroHook(); console.log(r.changed ? `${c.verified("✓")} Kiro hooks installed in ${r.path}` : c.muted(`Kiro hooks already present in ${r.path}`)); }
          else if (tg === "qwen") { const r = installQwenHook(); console.log(r.changed ? `${c.verified("✓")} Qwen Code hooks installed in ${r.path}` : c.muted(`Qwen Code hooks already present in ${r.path}`)); }
          else { console.error(`Unknown agent ${tg}. Supported: claude-code, cursor, codex, windsurf, gemini, grok, copilot, kiro, qwen, all.`); return 1; }
        }
        console.log(c.muted("Every install the agent makes (skills add, claude mcp add, npx …) is checked before it runs, what skills and MCP servers do in sessions is compared with their sandbox trace (vet-skills runtime), and a planted canary credential leaving the machine stops the session."));
        if (!readCanaries()?.canaries.length) {
          const yes = await askYesNo("Plant decoy credential files so the hook can prove exfiltration (vet-skills canary)? [Y/n] ");
          if (yes) { const r = plantCanaries(); console.log(c.muted(`${r.planted.length} canary credential${r.planted.length === 1 ? "" : "s"} planted (vet-skills canary to list or remove).`)); }
          else if (yes === false) console.log(c.muted("Skipped. Later: vet-skills canary install"));
        }
        if (!readOrg()) {
          const choice = await askTelemetry();
          if (choice !== null) setTelemetry(choice);
          console.log(c.muted(telemetryEnabled()
            ? "Anonymous signals on: when the hook sees a skill misbehave, it sends the skill name, version, kind of deviation and tool name (never content, hosts, paths or prompts) so the package is re-run in the honeypot for everyone. Schema: https://killerskills.ai/docs/cli#telemetry · off: vet-skills telemetry off"
            : "Anonymous signals off. Turn on: vet-skills telemetry on"));
        }
        return 0;
      }
      usage(); return 1;
    }

    default:
      console.error(`unknown command: ${cmd}`);
      usage();
      return 1;
  }
}

main().then((code) => process.exit(code), (e) => { console.error(e instanceof Error ? e.message : e); process.exit(1); });
