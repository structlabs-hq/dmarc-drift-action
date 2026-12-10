import { promises as dns } from "node:dns";

/**
 * Dependency-free SPF, DKIM and DMARC audit.
 * All network access goes through the injected `resolve` function so tests stay offline.
 */

export const RULES_VERSION = "action-2026.1";

export function normalizeDomain(raw) {
  const value = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
  if (!value) throw new Error("empty domain");
  if (value.length > 253) throw new Error(`domain too long: ${value}`);
  if (!/^[a-z0-9.-]+$/.test(value)) throw new Error(`invalid characters: ${value}`);
  const labels = value.split(".");
  if (labels.length < 2) throw new Error(`not an apex domain: ${value}`);
  for (const label of labels) {
    if (label.length < 2 || label.length > 63) throw new Error(`invalid label in ${value}`);
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) throw new Error(`invalid label in ${value}`);
  }
  return value;
}

export function parseList(input) {
  return String(input || "")
    .split(/[\n,]+/)
    .map((v) => v.trim())
    .filter(Boolean);
}

export function cleanTxt(records) {
  return (records || []).map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)).replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
}

export const defaultResolve = {
  txt: (name) => dns.resolveTxt(name),
  mx: (name) => dns.resolveMx(name),
};

function pickSpf(txts) {
  const spf = txts.filter((v) => /^v=spf1(\s|$)/i.test(v));
  return {
    present: spf.length > 0,
    multiple: spf.length > 1,
    record: spf[0] || null,
    plus_all: spf.some((v) => /(^|\s)\+all(\s|$)/i.test(v)),
    soft_fail: spf.some((v) => /(^|\s)~all(\s|$)/i.test(v)),
    hard_fail: spf.some((v) => /(^|\s)-all(\s|$)/i.test(v)),
  };
}

function pickDmarc(txts) {
  const record = txts.find((v) => /^v=DMARC1(\s*;|$)/i.test(v)) || null;
  const policy = record ? (record.match(/(?:^|;)\s*p\s*=\s*([a-z]+)/i)?.[1] || "").toLowerCase() : "";
  const subdomain = record ? (record.match(/(?:^|;)\s*sp\s*=\s*([a-z]+)/i)?.[1] || "").toLowerCase() : "";
  const reporting = record ? /(?:^|;)\s*rua\s*=/i.test(record) : false;
  return { present: Boolean(record), record, policy, subdomain, reporting };
}

function pickDkim(results) {
  const found = results.filter((r) => r.present).map((r) => r.selector);
  const missing = results.filter((r) => !r.present).map((r) => r.selector);
  return { found, missing, checked: results.map((r) => r.selector) };
}

export function scoreDomain(signals) {
  const issues = [];
  let score = 0;
  const spf = signals.spf;
  const dmarc = signals.dmarc;
  const dkim = signals.dkim;

  if (!spf.present) { score += 30; issues.push({ id: "spf_missing", severity: "fail", points: 30, message: "No SPF record published." }); }
  if (spf.multiple) { score += 20; issues.push({ id: "spf_multiple", severity: "fail", points: 20, message: "More than one SPF record; receivers may ignore both." }); }
  if (spf.plus_all) { score += 25; issues.push({ id: "spf_plus_all", severity: "fail", points: 25, message: "SPF uses +all, which authorises every sender." }); }
  if (spf.present && !spf.plus_all && !spf.soft_fail && !spf.hard_fail) { score += 5; issues.push({ id: "spf_no_all", severity: "warn", points: 5, message: "SPF has no clear all qualifier." }); }

  if (!dmarc.present) { score += 30; issues.push({ id: "dmarc_missing", severity: "fail", points: 30, message: "No DMARC record published." }); }
  else if (dmarc.policy === "none") { score += 15; issues.push({ id: "dmarc_none", severity: "warn", points: 15, message: "DMARC policy is p=none, so forged mail is only reported." }); }
  else if (dmarc.policy === "quarantine") { score += 5; issues.push({ id: "dmarc_quarantine", severity: "warn", points: 5, message: "DMARC policy is p=quarantine, not p=reject." }); }
  if (dmarc.present && !dmarc.reporting) { score += 3; issues.push({ id: "dmarc_no_reporting", severity: "info", points: 3, message: "DMARC has no rua reporting address." }); }
  if (dmarc.present && dmarc.policy && dmarc.subdomain === "none") { score += 7; issues.push({ id: "dmarc_subdomain_open", severity: "warn", points: 7, message: "DMARC sp=none leaves subdomains open." }); }

  if (dkim.found.length === 0) { score += 15; issues.push({ id: "dkim_missing", severity: "warn", points: 15, message: "No DKIM key found on the common selectors." }); }

  score = Math.max(0, Math.min(100, score));
  const grade = score <= 9 ? "A" : score <= 24 ? "B" : score <= 44 ? "C" : score <= 64 ? "D" : score <= 84 ? "E" : "F";
  const verdict = grade === "A" || grade === "B" ? "Low risk" : grade === "C" ? "Moderate risk" : grade === "D" ? "Weak" : "High risk";
  return { score, grade, verdict, issues };
}

export async function auditDomain(rawDomain, options = {}) {
  const resolve = options.resolve || defaultResolve;
  const selectors = (options.dkim_selectors && options.dkim_selectors.length ? options.dkim_selectors : ["default", "google", "selector1", "selector2", "k1"]);
  const domain = normalizeDomain(rawDomain);

  const [spfTxt, dmarcTxt, mx] = await Promise.all([
    resolve.txt(domain).catch(() => []),
    resolve.txt(`_dmarc.${domain}`).catch(() => []),
    resolve.mx(domain).catch(() => []),
  ]);

  const dkimResults = [];
  for (const selector of selectors.slice(0, 5)) {
    try {
      const txts = cleanTxt(await resolve.txt(`${selector}._domainkey.${domain}`));
      const record = txts.find((v) => /(^|;)\s*v\s*=\s*DKIM1/i.test(v) || /(^|;)\s*p\s*=/.test(v)) || null;
      dkimResults.push({ selector, present: Boolean(record), record: record ? record.slice(0, 200) : null });
    } catch {
      dkimResults.push({ selector, present: false, record: null });
    }
  }

  const signals = {
    spf: pickSpf(cleanTxt(spfTxt)),
    dmarc: pickDmarc(cleanTxt(dmarcTxt)),
    dkim: pickDkim(dkimResults),
    mx: (mx || []).map((m) => m.exchange).filter(Boolean),
  };
  const scored = scoreDomain(signals);
  return {
    domain,
    observed_at: new Date().toISOString(),
    rules_version: RULES_VERSION,
    signals,
    ...scored,
  };
}

export function diffBaseline(audit, baseline) {
  if (!baseline) return [];
  const before = baseline[audit.domain] || null;
  if (!before) return [];
  const changes = [];
  const pairs = [
    ["spf", before.spf ?? null, audit.signals.spf.record ?? null],
    ["dmarc", before.dmarc ?? null, audit.signals.dmarc.record ?? null],
    ["dkim", (before.dkim || []).join(","), (audit.signals.dkim.found || []).join(",")],
  ];
  for (const [field, oldValue, newValue] of pairs) {
    if (String(oldValue || "") !== String(newValue || "")) changes.push({ field, before: oldValue, after: newValue });
  }
  if (typeof before.score === "number" && before.score !== audit.score) changes.push({ field: "score", before: before.score, after: audit.score });
  return changes;
}

export function baselineFrom(audits) {
  const out = {};
  for (const audit of audits) {
    out[audit.domain] = {
      spf: audit.signals.spf.record ?? null,
      dmarc: audit.signals.dmarc.record ?? null,
      dkim: audit.signals.dkim.found || [],
      score: audit.score,
      grade: audit.grade,
    };
  }
  return out;
}

export function exitCode(audits, driftDomains, failOn) {
  if (!["none", "warn", "fail"].includes(failOn)) return 2;
  if (failOn === "none") return 0;
  const hasFail = audits.some((a) => a.issues.some((i) => i.severity === "fail"));
  const hasWarn = audits.some((a) => a.issues.some((i) => i.severity === "warn"));
  if (failOn === "warn" && (hasWarn || hasFail || driftDomains.length > 0)) return 1;
  if (failOn === "fail" && (hasFail || driftDomains.length > 0)) return 1;
  return 0;
}
