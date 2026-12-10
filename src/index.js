#!/usr/bin/env node
import { readFileSync, appendFileSync, existsSync } from "node:fs";
import { auditDomain, baselineFrom, diffBaseline, exitCode, normalizeDomain, parseList } from "./audit.js";

function input(name, fallback = "") {
  const key = `INPUT_${name.toUpperCase()}`;
  return process.env[key] !== undefined ? process.env[key] : fallback;
}

function esc(value) {
  return String(value == null ? "" : value).replace(/\|/g, "\\|").replace(/\n/g, " ");
}

async function main() {
  let domains;
  let selectors;
  let failOn;
  try {
    domains = parseList(input("domains")).map((d) => d.toLowerCase());
    selectors = parseList(input("dkim_selectors")) || ["default", "google", "selector1", "selector2", "k1"];
    failOn = input("fail_on", "none").trim().toLowerCase();
    if (domains.length === 0) throw new Error("input 'domains' is empty");
    if (!["none", "warn", "fail"].includes(failOn)) throw new Error(`invalid fail_on: ${failOn}`);
    for (const domain of domains) normalizeDomain(domain);
  } catch (err) {
    console.error(`::error::${err.message}`);
    process.exit(2);
  }

  const baselinePath = input("baseline").trim();
  let baseline = null;
  if (baselinePath) {
    if (!existsSync(baselinePath)) {
      console.error(`::error::baseline not found: ${baselinePath}`);
      process.exit(2);
    }
    try {
      baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
    } catch {
      console.error(`::error::baseline is not valid JSON: ${baselinePath}`);
      process.exit(2);
    }
  }

  const audits = [];
  const failures = [];
  for (const domain of domains) {
    try {
      audits.push(await auditDomain(domain, { dkim_selectors: selectors.slice(0, 5) }));
    } catch (err) {
      failures.push({ domain, reason: err.message });
      console.log(`::warning::${domain}: ${err.message}`);
    }
  }

  const changes = [];
  const driftDomains = [];
  if (baseline) {
    for (const audit of audits) {
      const diff = diffBaseline(audit, baseline);
      if (diff.length) {
        driftDomains.push(audit.domain);
        changes.push({ domain: audit.domain, items: diff });
      }
    }
  }

  const lines = [];
  lines.push("## DMARC Drift Action");
  lines.push("");
  lines.push(`Checked **${audits.length}** domain(s) at ${new Date().toISOString()}. Rule set \`action-2026.1\`.`);
  lines.push("");
  lines.push("| Domain | Grade | Score | SPF | DMARC | DKIM selectors |");
  lines.push("| --- | --- | --- | --- | --- | --- |");
  for (const audit of audits) {
    const spf = audit.signals.spf.present ? (audit.signals.spf.plus_all ? "`+all`" : "present") : "missing";
    const dmarc = audit.signals.dmarc.present ? `p=${audit.signals.dmarc.policy || "?"}` : "missing";
    const dkim = audit.signals.dkim.found.length ? audit.signals.dkim.found.join(", ") : "none found";
    lines.push(`| ${esc(audit.domain)} | ${audit.grade} | ${audit.score} | ${spf} | ${dmarc} | ${esc(dkim)} |`);
  }
  if (changes.length) {
    lines.push("");
    lines.push("### Baseline drift");
    for (const change of changes) {
      for (const item of change.items) {
        lines.push(`- **${esc(change.domain)}** ${item.field}: \`${esc(item.before)}\` → \`${esc(item.after)}\``);
      }
    }
  }
  if (failures.length) {
    lines.push("");
    lines.push("### Could not audit");
    for (const f of failures) lines.push(`- ${esc(f.domain)}: ${esc(f.reason)}`);
  }
  const baselineJson = JSON.stringify(baselineFrom(audits), null, 2);
  lines.push("### Baseline JSON");
  lines.push("Save this block as the baseline input for the next run.");
  lines.push("```json");
  lines.push(baselineJson);
  lines.push("```");
  lines.push("");
  const checker = input("checker_url", "https://structlabs-spoof-checker.pages.dev");
  lines.push("");
  lines.push(`Public checker: ${checker}`);
  lines.push("");
  const summary = lines.join("\n");

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) appendFileSync(summaryPath, summary + "\n");
  else console.log(summary);

  if (driftDomains.length) console.log(`::warning::baseline drift on ${driftDomains.join(", ")}`);
  process.exit(exitCode(audits, driftDomains, failOn));
}

main().catch((err) => {
  console.error(`::error::${err.stack || err.message}`);
  process.exit(2);
});
