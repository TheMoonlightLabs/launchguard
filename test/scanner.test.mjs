import test from "node:test";
import assert from "node:assert/strict";
import {
  isPrivateOrBlockedHost,
  validatePublicUrl,
  scanTextForSecrets,
  extractNextData,
  extractScriptUrls,
  auditSecurityHeaders,
  runScan,
} from "../src/scanner.mjs";

test("SSRF guard blocks loopback, RFC1918, metadata, and IPv6 private hosts", () => {
  for (const h of [
    "localhost",
    "localhost.",
    "127.0.0.1",
    "10.0.0.5",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.google.internal.",
    "agent-net",
    "compute-wager",
    "::1",
    "fe80::1",
    "foo.internal",
  ]) {
    assert.equal(isPrivateOrBlockedHost(h), true, `Expected ${h} to be blocked`);
  }
  assert.equal(isPrivateOrBlockedHost("example.com"), false);
  assert.equal(isPrivateOrBlockedHost("press.sorcora.com"), false);
});

test("validatePublicUrl rejects non-http, credentials, and private IPs", () => {
  assert.equal(validatePublicUrl("file:///etc/passwd").ok, false);
  assert.equal(validatePublicUrl("https://user:pass@example.com").ok, false);
  assert.equal(validatePublicUrl("http://169.254.169.254/latest/meta-data").ok, false);
  const ok = validatePublicUrl("example.com");
  assert.equal(ok.ok, true);
  assert.equal(ok.url.href, "https://example.com/");
});

test("scanTextForSecrets catches high-precision secrets and masks them", () => {
  const stripeFake = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("_");
  const awsFake = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const openaiFake = ["sk", "proj", "abcdefghijklmnopqrstuvwxyz1234567890"].join("-");
  const sample = [
    `const k1 = '${stripeFake}';`,
    `const k2 = '${awsFake}';`,
    `const k3 = '${openaiFake}';`,
  ].join("\n");
  const findings = scanTextForSecrets(sample, "https://example.com/app.js");
  assert.equal(findings.length, 3);
  for (const f of findings) {
    assert.equal(f.severity, "critical");
    assert.ok(f.preview.includes("..."), "Secret must be masked");
    assert.ok(!f.preview.includes("51AbCdEfGhIjKlMnOpQrStUvWxYz"), "Full secret must never leak");
  }
});

test("Supabase JWT detector flags service_role but ignores anon key", () => {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const header = b64({ alg: "HS256", typ: "JWT" });
  const anonJwt = `${header}.${b64({ iss: "supabase", role: "anon" })}.sig1234567890abcd`;
  const serviceJwt = `${header}.${b64({ iss: "supabase", role: "service_role" })}.sig1234567890abcd`;

  const anonFindings = scanTextForSecrets(`const key = "${anonJwt}";`, "app.js");
  assert.equal(anonFindings.length, 0);

  const serviceFindings = scanTextForSecrets(`const key = "${serviceJwt}";`, "app.js");
  assert.equal(serviceFindings.length, 1);
  assert.equal(serviceFindings[0].id, "supabase-service-role");
  assert.equal(serviceFindings[0].severity, "critical");
});

test("runScan blocks redirect-to-private SSRF and audits JS bundles + /.env", async () => {
  const redirectMock = async () =>
    new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data" } });
  const blocked = await runScan("https://evil.example.com", redirectMock);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.status, 502);
  assert.match(blocked.error, /SSRF/);

  const goodMock = async (url) => {
    if (url === "https://demo.example.com/") {
      return new Response('<html><script src="/bundle.js"></script></html>', {
        status: 200,
        headers: { "content-type": "text/html", "x-content-type-options": "nosniff" },
      });
    }
    if (url === "https://demo.example.com/bundle.js") {
      const stripeFake = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("_");
      return new Response(`const stripe="${stripeFake}";\n//# sourceMappingURL=bundle.js.map`, {
        status: 200,
        headers: { "content-type": "application/javascript" },
      });
    }
    if (url === "https://demo.example.com/.env") {
      return new Response("DATABASE_URL=postgres://user:pass@host/db\n", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    }
    return new Response("Not Found", { status: 404 });
  };

  const report = await runScan("https://demo.example.com", goodMock);
  assert.equal(report.ok, true);
  assert.equal(report.grade, "F");
  assert.ok(report.findings.some((f) => f.id === "stripe-live-secret"));
  assert.ok(report.findings.some((f) => f.id === "exposed-dotenv"));
  assert.ok(report.findings.some((f) => f.id === "exposed-sourcemap-ref"));
});

test("v0.2: __NEXT_DATA__ extraction and high-entropy secret detection", () => {
  const html = '<html><script id="__NEXT_DATA__" type="application/json">{"props":{"apiKey":"Zp9Qx7Lm2Nv8Kr4Wt6Yb1Hj3Fd5Cg0As"}}</script></html>';
  const nextData = extractNextData(html);
  assert.ok(nextData.includes("Zp9Qx7"));
  const findings = scanTextForSecrets(nextData, "https://app.example.com/#__NEXT_DATA__");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "high-entropy-secret");
  assert.equal(findings[0].severity, "medium");

  // Low-entropy placeholder must NOT trigger
  const benign = scanTextForSecrets('const apiKey = "example_placeholder_key_1234567890";', "app.js");
  assert.equal(benign.length, 0);
});

test("v0.3 (sig-005): catches Base64-encoded and URL-encoded transformed secrets", () => {
  const stripeFake = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("_");
  const b64Secret = Buffer.from(stripeFake, "utf8").toString("base64");
  const urlSecret = encodeURIComponent(stripeFake).replace(/_/g, "%5F");

  const b64Findings = scanTextForSecrets(`const cfg = atob("${b64Secret}");`, "app.js");
  assert.ok(b64Findings.some((f) => f.id === "transformed-base64-stripe-live-secret"));

  const urlFindings = scanTextForSecrets(`const q = "token=${urlSecret}";`, "app.js");
  assert.ok(urlFindings.some((f) => f.id === "transformed-url-stripe-live-secret"));
});
