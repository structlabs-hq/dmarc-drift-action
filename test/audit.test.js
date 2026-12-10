import test from "node:test";
import assert from "node:assert/strict";
import { auditDomain, baselineFrom, diffBaseline, exitCode, normalizeDomain, parseList } from "../src/audit.js";

function stub(records) {
  return {
    txt: async (name) => {
      const value = records[name];
      if (value === undefined) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
      return value.map((v) => [v]);
    },
    mx: async (name) => records[`mx:${name}`] || [],
  };
}

const good = {
  "good.example": ["v=spf1 include:_spf.good.example -all"],
  "_dmarc.good.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@good.example"],
  "default._domainkey.good.example": ["v=DKIM1; k=rsa; p=MIGfMA0GCSq"],
  "mx:good.example": [{ exchange: "mail.good.example", priority: 10 }],
};

const weak = {
  "weak.example": ["v=spf1 +all"],
  "_dmarc.weak.example": ["v=DMARC1; p=none; sp=none"],
  "mx:weak.example": [{ exchange: "mail.weak.example", priority: 10 }],
};

test("normalizeDomain rejects URLs and single labels", () => {
  assert.equal(normalizeDomain("Example.COM."), "example.com");
  assert.throws(() => normalizeDomain("https://example.com"));
  assert.throws(() => normalizeDomain("localhost"));
});

test("parseList handles comma and newline input", () => {
  assert.deepEqual(parseList("a.com, b.com\nc.com"), ["a.com", "b.com", "c.com"]);
});

test("healthy domain grades A and has no fail issues", async () => {
  const audit = await auditDomain("good.example", { dkim_selectors: ["default"], resolve: stub(good) });
  assert.equal(audit.grade, "A");
  assert.equal(audit.signals.spf.hard_fail, true);
  assert.equal(audit.signals.dmarc.policy, "reject");
  assert.deepEqual(audit.signals.dkim.found, ["default"]);
  assert.equal(audit.issues.filter((i) => i.severity === "fail").length, 0);
});

test("weak domain detects +all, p=none, open subdomains and missing DKIM", async () => {
  const audit = await auditDomain("weak.example", { dkim_selectors: ["default", "google"], resolve: stub(weak) });
  const ids = audit.issues.map((i) => i.id);
  assert.ok(ids.includes("spf_plus_all"));
  assert.ok(ids.includes("dmarc_none"));
  assert.ok(ids.includes("dmarc_subdomain_open"));
  assert.ok(ids.includes("dkim_missing"));
  assert.ok(["D", "E", "F"].includes(audit.grade));
});

test("baseline diff reports SPF and score changes", async () => {
  const audit = await auditDomain("good.example", { dkim_selectors: ["default"], resolve: stub(good) });
  const baseline = baselineFrom([audit]);
  assert.deepEqual(diffBaseline(audit, baseline), []);
  baseline["good.example"].spf = "v=spf1 include:old.example -all";
  baseline["good.example"].score = 99;
  const changes = diffBaseline(audit, baseline);
  assert.ok(changes.some((c) => c.field === "spf"));
  assert.ok(changes.some((c) => c.field === "score"));
});

test("exit codes follow fail_on", async () => {
  const bad = await auditDomain("weak.example", { dkim_selectors: ["default"], resolve: stub(weak) });
  const goodAudit = await auditDomain("good.example", { dkim_selectors: ["default"], resolve: stub(good) });
  assert.equal(exitCode([bad], [], "none"), 0);
  assert.equal(exitCode([goodAudit], [], "warn"), 0);
  assert.equal(exitCode([bad], [], "warn"), 1);
  assert.equal(exitCode([goodAudit], ["good.example"], "warn"), 1);
  assert.equal(exitCode([bad], [], "fail"), 1);
  assert.equal(exitCode([goodAudit], [], "fail"), 0);
  assert.equal(exitCode([goodAudit], [], "bogus"), 2);
});

test("baselineFrom emits a round-trippable baseline", async () => {
  const audit = await auditDomain("good.example", { dkim_selectors: ["default"], resolve: stub(good) });
  const baseline = baselineFrom([audit]);
  assert.equal(baseline["good.example"].grade, "A");
  assert.deepEqual(baseline["good.example"].dkim, ["default"]);
  assert.deepEqual(diffBaseline(audit, baseline), []);
});

test("invalid domain exits 2 before the audit loop", async () => {
  const { spawnSync } = await import("node:child_process");
  const run = spawnSync(process.execPath, ["src/index.js"], {
    cwd: new URL("..", import.meta.url).pathname,
    env: { ...process.env, INPUT_DOMAINS: "not_a_domain", INPUT_FAIL_ON: "fail", INPUT_DKIM_SELECTORS: "default" },
    encoding: "utf8",
  });
  assert.equal(run.status, 2);
});
