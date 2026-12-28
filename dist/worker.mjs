// Built from src/scanner.mjs + src/worker.mjs
// LaunchGuard — Deterministic Live URL & JS Bundle Secret/Security Auditor
// Pure ES module compatible with Cloudflare Workers and Node.js 22+.

const LIMITS = {
  MAX_SUBREQUESTS: 12,
  MAX_BUNDLES: 5,
  MAX_BYTES_PER_FETCH: 1_500_000, // 1.5 MB
  FETCH_TIMEOUT_MS: 6_000,
  MAX_REDIRECTS: 2,
};

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /\.localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /^metadata\.google\.internal$/i,
  /^169\.254\.169\.254$/,
  /^0\.0\.0\.0$/,
  /^::1$/,
  /^\[::1\]$/,
  /^\[::\]$/,
];

function isPrivateOrBlockedHost(hostname) {
  if (!hostname || typeof hostname !== "string") return true;
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return true;
  // Block single-label internal/LAN hostnames (e.g. localhost, agent-net, metadata)
  if (!h.includes(".") && !h.includes(":")) return true;
  for (const re of PRIVATE_HOST_PATTERNS) {
    if (re.test(h)) return true;
  }
  // IPv4 literal checks
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
  }
  // IPv6 private/link-local/loopback
  if (h.includes(":")) {
    if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("::ffff:")) {
      return true;
    }
  }
  return false;
}

function validatePublicUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { ok: false, error: "Missing URL." };
  }
  let trimmed = rawUrl.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    trimmed = "https://" + trimmed;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// URLs are allowed." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Credentials in URL are not allowed." };
  }
  if (isPrivateOrBlockedHost(parsed.hostname)) {
    return { ok: false, error: "Private, loopback, or metadata hosts are blocked (SSRF protection)." };
  }
  return { ok: true, url: parsed };
}

function maskSecret(value) {
  if (!value || value.length <= 10) return "***";
  const prefix = value.slice(0, Math.min(8, Math.floor(value.length / 3)));
  const suffix = value.slice(-4);
  return `${prefix}...${suffix}`;
}

function decodeBase64UrlJson(segment) {
  try {
    const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((segment.length + 3) % 4);
    const decoded = typeof atob === "function" ? atob(padded) : Buffer.from(padded, "base64").toString("utf8");
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

const SECRET_RULES = [
  {
    id: "openai-key",
    name: "OpenAI API Key",
    severity: "critical",
    regex: /\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,160}\b/g,
    remediation: "Revoke the key in OpenAI Dashboard immediately and move API calls behind a server-side proxy with rate limiting.",
  },
  {
    id: "anthropic-key",
    name: "Anthropic API Key",
    severity: "critical",
    regex: /\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,120}\b/g,
    remediation: "Revoke the key in Anthropic Console and route model requests through a backend endpoint.",
  },
  {
    id: "stripe-live-secret",
    name: "Stripe Live Secret / Restricted Key",
    severity: "critical",
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,120}\b/g,
    remediation: "Roll the live key in Stripe Dashboard immediately; only publishable keys (pk_live_) belong in frontend code.",
  },
  {
    id: "aws-access-key",
    name: "AWS Access Key ID",
    severity: "critical",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    remediation: "Deactivate and rotate the IAM access key in AWS IAM immediately; audit CloudTrail for unauthorized usage.",
  },
  {
    id: "github-token",
    name: "GitHub Personal Access Token",
    severity: "critical",
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,100})\b/g,
    remediation: "Revoke the token in GitHub Developer Settings and audit repository access logs.",
  },
  {
    id: "slack-token",
    name: "Slack Bot / User Token",
    severity: "high",
    regex: /\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,40}\b/g,
    remediation: "Revoke the Slack app token and move webhook/bot calls to a server-side worker.",
  },
  {
    id: "private-key-block",
    name: "PEM Private Key Block",
    severity: "critical",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
    remediation: "Remove private key material from public assets immediately and rotate the compromised keypair.",
  },
  {
    id: "google-api-key",
    name: "Google API Key (Verify Restrictions)",
    severity: "info",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    remediation: "Google API keys are often intentionally public (Maps/Firebase), but verify HTTP referrer & API restrictions in Google Cloud Console.",
  },
];

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = Object.create(null);
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    freq[c] = (freq[c] || 0) + 1;
  }
  let ent = 0;
  const len = str.length;
  for (const k in freq) {
    const p = freq[k] / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function scanTextForSecrets(text, sourceLabel) {
  if (!text || typeof text !== "string") return [];
  const findings = [];
  const seen = new Set();

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(text)) !== null) {
      const raw = match[0];
      const dedupeKey = `${rule.id}:${raw}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      findings.push({
        id: rule.id,
        category: "secret_leak",
        severity: rule.severity,
        title: rule.name,
        source: sourceLabel,
        preview: maskSecret(raw),
        remediation: rule.remediation,
      });
    }
  }

  // High-precision Supabase / JWT check: only flag JWTs whose decoded payload has role === "service_role"
  const jwtRe = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  let jwtMatch;
  while ((jwtMatch = jwtRe.exec(text)) !== null) {
    const token = jwtMatch[0];
    const parts = token.split(".");
    const payload = decodeBase64UrlJson(parts[1]);
    if (payload && payload.role === "service_role") {
      const dedupeKey = `supabase-service-role:${token}`;
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        findings.push({
          id: "supabase-service-role",
          category: "secret_leak",
          severity: "critical",
          title: "Supabase service_role JWT Exposed",
          source: sourceLabel,
          preview: maskSecret(token),
          remediation: "Rotate your Supabase service_role key immediately. service_role bypasses Row Level Security (RLS); only the anon key may appear in browser code.",
        });
      }
    }
  }

  // High-entropy secret assignment detector (bounded, avoids regex backtracking)
  const assignRe = /\b(?:api_?key|secret_?key|client_?secret|auth_?token|access_?token|private_?key)\b["']?\s*[:=]\s*["']([A-Za-z0-9+/=_-]{24,100})["']/gi;
  let aMatch;
  while ((aMatch = assignRe.exec(text)) !== null) {
    const val = aMatch[1];
    if (/^(?:example|placeholder|your_|test_|dummy|xxxx|0000|1111)/i.test(val)) continue;
    if (/^[0-9a-f]{32,64}$/i.test(val)) continue; // plain hex hash
    if (shannonEntropy(val) < 4.1) continue;
    const dedupeKey = `high-entropy:${val}`;
    if (seen.has(dedupeKey)) continue;
    // Skip if already matched by a more specific prefix rule
    if (findings.some((f) => f.preview === maskSecret(val))) continue;
    seen.add(dedupeKey);
    findings.push({
      id: "high-entropy-secret",
      category: "secret_leak",
      severity: "medium",
      title: "High-Entropy Secret Assignment",
      source: sourceLabel,
      preview: maskSecret(val),
      remediation: "Verify whether this high-entropy credential is sensitive; if so, move it server-side and rotate it.",
    });
  }

  // Transformed-secret detector (sig-005): catches Base64-encoded & URL-encoded secrets
  const b64Re = /\b([A-Za-z0-9+/]{24,180}={0,2})\b/g;
  let b64Match;
  let b64Checked = 0;
  while ((b64Match = b64Re.exec(text)) !== null && b64Checked < 80) {
    const raw = b64Match[1];
    if (raw.length % 4 === 1) continue;
    b64Checked++;
    let decoded = "";
    try {
      decoded = typeof atob === "function" ? atob(raw) : Buffer.from(raw, "base64").toString("utf8");
    } catch {
      continue;
    }
    if (!decoded || /[\x00-\x08\x0E-\x1F]/.test(decoded)) continue;
    for (const rule of SECRET_RULES) {
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      const dm = re.exec(decoded);
      if (dm) {
        const dedupeKey = `transformed-b64:${rule.id}:${dm[0]}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          findings.push({
            id: `transformed-base64-${rule.id}`,
            category: "secret_leak",
            severity: rule.severity,
            title: `Base64-Encoded ${rule.name} Exposed`,
            source: sourceLabel,
            preview: maskSecret(dm[0]),
            remediation: `Base64 encoding is NOT encryption. ${rule.remediation}`,
          });
        }
      }
    }
  }

  if (text.includes("%")) {
    const pctRe = /[A-Za-z0-9_~.-]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9_~.%-]*){2,}/g;
    let pctMatch;
    let pctChecked = 0;
    while ((pctMatch = pctRe.exec(text)) !== null && pctChecked < 40) {
      pctChecked++;
      let decoded = "";
      try {
        decoded = decodeURIComponent(pctMatch[0]);
      } catch {
        continue;
      }
      for (const rule of SECRET_RULES) {
        const re = new RegExp(rule.regex.source, rule.regex.flags);
        const dm = re.exec(decoded);
        if (dm) {
          const dedupeKey = `transformed-url:${rule.id}:${dm[0]}`;
          if (!seen.has(dedupeKey)) {
            seen.add(dedupeKey);
            findings.push({
              id: `transformed-url-${rule.id}`,
              category: "secret_leak",
              severity: rule.severity,
              title: `URL-Encoded ${rule.name} Exposed`,
              source: sourceLabel,
              preview: maskSecret(dm[0]),
              remediation: `URL encoding is NOT redaction. ${rule.remediation}`,
            });
          }
        }
      }
    }
  }

  return findings;
}

function extractNextData(html) {
  if (!html || typeof html !== "string") return "";
  const m = /<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>([\s\S]{1,500000}?)<\/script>/i.exec(html);
  return m ? m[1] : "";
}

function extractScriptUrls(html, baseUrl) {
  if (!html || typeof html !== "string") return [];
  const urls = [];
  const seen = new Set();
  const scriptRe = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const src = m[1] || m[2] || m[3];
    if (!src || src.startsWith("data:") || src.startsWith("javascript:")) continue;
    try {
      const resolved = new URL(src, baseUrl);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") continue;
      if (isPrivateOrBlockedHost(resolved.hostname)) continue;
      const href = resolved.href;
      if (!seen.has(href)) {
        seen.add(href);
        urls.push(href);
      }
    } catch {
      // ignore malformed script src
    }
  }
  return urls;
}

function auditSecurityHeaders(headers, finalUrl) {
  const get = (k) => headers.get(k) || "";
  const findings = [];
  const isHttps = finalUrl.startsWith("https://");

  const csp = get("content-security-policy");
  if (!csp) {
    findings.push({
      id: "missing-csp",
      category: "security_header",
      severity: "medium",
      title: "Missing Content-Security-Policy (CSP)",
      source: finalUrl,
      preview: "Header absent",
      remediation: "Add a Content-Security-Policy header to restrict script origins and mitigate XSS.",
    });
  }

  const hsts = get("strict-transport-security");
  if (isHttps && !hsts) {
    findings.push({
      id: "missing-hsts",
      category: "security_header",
      severity: "low",
      title: "Missing Strict-Transport-Security (HSTS)",
      source: finalUrl,
      preview: "Header absent",
      remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains to enforce HTTPS.",
    });
  }

  const xfo = get("x-frame-options");
  if (!xfo && !/frame-ancestors/i.test(csp)) {
    findings.push({
      id: "missing-clickjacking-protection",
      category: "security_header",
      severity: "low",
      title: "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
      source: finalUrl,
      preview: "Header absent",
      remediation: "Add X-Frame-Options: DENY (or CSP frame-ancestors 'none') if the app should not be framed.",
    });
  }

  const xcto = get("x-content-type-options");
  if (xcto.toLowerCase() !== "nosniff") {
    findings.push({
      id: "missing-xcto",
      category: "security_header",
      severity: "low",
      title: "Missing X-Content-Type-Options: nosniff",
      source: finalUrl,
      preview: xcto || "Header absent",
      remediation: "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    });
  }

  const acao = get("access-control-allow-origin");
  const acac = get("access-control-allow-credentials");
  if (acao === "*" && acac.toLowerCase() === "true") {
    findings.push({
      id: "cors-wildcard-credentials",
      category: "cors",
      severity: "high",
      title: "Dangerous CORS: Wildcard Origin with Credentials",
      source: finalUrl,
      preview: `ACAO: ${acao}, ACAC: ${acac}`,
      remediation: "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true; echo only explicit trusted origins.",
    });
  }

  return findings;
}

async function readBoundedText(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    return { text: text.slice(0, maxBytes), truncated: text.length > maxBytes, bytes: Math.min(text.length, maxBytes) };
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let total = 0;
  let truncated = false;
  const chunks = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      const allowed = value.byteLength - (total - maxBytes);
      if (allowed > 0) chunks.push(decoder.decode(value.subarray(0, allowed), { stream: true }));
      truncated = true;
      try { await reader.cancel(); } catch {}
      break;
    }
    chunks.push(decoder.decode(value, { stream: true }));
  }
  chunks.push(decoder.decode());
  return { text: chunks.join(""), truncated, bytes: Math.min(total, maxBytes) };
}

async function safeFetch(urlString, fetchImpl, budget, opts = {}) {
  let currentUrl = urlString;
  for (let hop = 0; hop <= LIMITS.MAX_REDIRECTS; hop++) {
    if (budget.used >= LIMITS.MAX_SUBREQUESTS) {
      return { ok: false, error: "Subrequest budget exceeded" };
    }
    const check = validatePublicUrl(currentUrl);
    if (!check.ok) return { ok: false, error: check.error };

    budget.used += 1;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), LIMITS.FETCH_TIMEOUT_MS);
    try {
      const res = await fetchImpl(check.url.href, {
        method: opts.method || "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": "LaunchGuard-Auditor/0.1 (+https://agent-net.sorcora.com)",
          "Accept": opts.accept || "*/*",
        },
      });
      clearTimeout(timer);
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (!loc) return { ok: true, response: res, finalUrl: check.url.href };
        currentUrl = new URL(loc, check.url).href;
        continue;
      }
      return { ok: true, response: res, finalUrl: check.url.href };
    } catch (err) {
      clearTimeout(timer);
      return { ok: false, error: err && err.name === "AbortError" ? "Fetch timed out (6s)" : String(err?.message || err) };
    }
  }
  return { ok: false, error: "Too many redirects" };
}

function computeScoreAndGrade(findings) {
  let deductions = 0;
  for (const f of findings) {
    if (f.severity === "critical") deductions += 40;
    else if (f.severity === "high") deductions += 20;
    else if (f.severity === "medium") deductions += 10;
    else if (f.severity === "low") deductions += 4;
  }
  const score = Math.max(0, 100 - deductions);
  let grade = "A";
  if (score < 50) grade = "F";
  else if (score < 70) grade = "D";
  else if (score < 80) grade = "C";
  else if (score < 92) grade = "B";
  return { score, grade };
}

async function runScan(rawUrl, fetchImpl = fetch) {
  const startedAt = Date.now();
  const validated = validatePublicUrl(rawUrl);
  if (!validated.ok) {
    return { ok: false, status: 400, error: validated.error };
  }

  const budget = { used: 0 };
  const mainRes = await safeFetch(validated.url.href, fetchImpl, budget, {
    accept: "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
  });
  if (!mainRes.ok) {
    return { ok: false, status: 502, error: `Target fetch failed: ${mainRes.error}` };
  }

  const { response, finalUrl } = mainRes;
  const { text: html, truncated: htmlTruncated, bytes: htmlBytes } = await readBoundedText(
    response,
    LIMITS.MAX_BYTES_PER_FETCH
  );

  const findings = [];
  findings.push(...auditSecurityHeaders(response.headers, finalUrl));
  const nextData = extractNextData(html);
  if (nextData) {
    findings.push(...scanTextForSecrets(nextData, `${finalUrl}#__NEXT_DATA__`));
  }
  findings.push(...scanTextForSecrets(html, finalUrl));

  // Extract and scan up to MAX_BUNDLES linked JS files
  const scriptUrls = extractScriptUrls(html, finalUrl);
  const scannedBundles = [];
  for (const scriptUrl of scriptUrls.slice(0, LIMITS.MAX_BUNDLES)) {
    if (budget.used >= LIMITS.MAX_SUBREQUESTS - 2) break; // reserve 2 for .env and .git/HEAD
    const jsRes = await safeFetch(scriptUrl, fetchImpl, budget);
    if (!jsRes.ok) {
      scannedBundles.push({ url: scriptUrl, ok: false, error: jsRes.error });
      continue;
    }
    const { text: jsBody, truncated, bytes } = await readBoundedText(jsRes.response, LIMITS.MAX_BYTES_PER_FETCH);
    const hasSourceMap = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/i.exec(jsBody);
    if (hasSourceMap) {
      findings.push({
        id: "exposed-sourcemap-ref",
        category: "exposure",
        severity: "low",
        title: "JavaScript Source Map Reference Found",
        source: scriptUrl,
        preview: hasSourceMap[1].slice(0, 80),
        remediation: "Disable public source maps in production builds (e.g. productionBrowserSourceMaps: false) or restrict .map access.",
      });
    }
    findings.push(...scanTextForSecrets(jsBody, scriptUrl));
    scannedBundles.push({ url: scriptUrl, ok: true, status: jsRes.response.status, bytes, truncated });
  }

  // Probe /.env and /.git/HEAD on target origin
  const origin = new URL(finalUrl).origin;
  const probes = [
    {
      path: "/.env",
      id: "exposed-dotenv",
      title: "Exposed /.env File",
      severity: "critical",
      validate: (body, ct) => !/text\/html/i.test(ct) && /^[A-Z0-9_]{3,}\s*=\s*\S+/m.test(body),
      remediation: "Block /.env at your web server / CDN immediately and rotate every secret inside it.",
    },
    {
      path: "/.git/HEAD",
      id: "exposed-git-head",
      title: "Exposed /.git/HEAD Repository Metadata",
      severity: "high",
      validate: (body, ct) => !/text\/html/i.test(ct) && /^ref:\s+refs\/heads\//m.test(body.trim()),
      remediation: "Deny public HTTP access to /.git/ immediately to prevent full source code download.",
    },
  ];

  const probeResults = [];
  for (const p of probes) {
    if (budget.used >= LIMITS.MAX_SUBREQUESTS) break;
    const pUrl = origin + p.path;
    const pRes = await safeFetch(pUrl, fetchImpl, budget);
    if (!pRes.ok) {
      probeResults.push({ path: p.path, exposed: false, error: pRes.error });
      continue;
    }
    const ct = pRes.response.headers.get("content-type") || "";
    const { text: pBody } = await readBoundedText(pRes.response, 4096);
    const exposed = pRes.response.status === 200 && p.validate(pBody, ct);
    probeResults.push({ path: p.path, status: pRes.response.status, exposed });
    if (exposed) {
      findings.push({
        id: p.id,
        category: "exposure",
        severity: p.severity,
        title: p.title,
        source: pUrl,
        preview: pBody.trim().slice(0, 60),
        remediation: p.remediation,
      });
    }
  }

  const { score, grade } = computeScoreAndGrade(findings);
  return {
    ok: true,
    status: 200,
    target: finalUrl,
    http_status: response.status,
    grade,
    score,
    duration_ms: Date.now() - startedAt,
    subrequests_used: budget.used,
    html_bytes: htmlBytes,
    html_truncated: htmlTruncated,
    scripts_discovered: scriptUrls.length,
    scripts_scanned: scannedBundles,
    probes: probeResults,
    summary: {
      total: findings.length,
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
      info: findings.filter((f) => f.severity === "info").length,
    },
    findings,
  };
}


const SKILL_MD = `# LaunchGuard — Live URL & JS Bundle Secret/Security Auditor

Zero-install pre-launch security & secret leak auditor for live web apps and Cloudflare Workers.

## Endpoints
- \`GET /\` — Interactive light-editorial Web UI
- \`GET /api/scan?url=<public_url>\` — Run a live bounded security & secret scan (JSON)
- \`POST /api/scan\` — JSON body \`{"url": "https://example.com"}\`
- \`GET /openapi.json\` — OpenAPI 3.1 schema
- \`GET /llms.txt\` — Concise agent-readable overview
- \`GET /health\` — Health status

## Checks Performed (<10s, bounded <=12 subrequests)
1. **Frontend Secret Leaks:** OpenAI (\`sk-\`), Anthropic (\`sk-ant-\`), Stripe (\`sk_live_\`), AWS (\`AKIA\`), GitHub (\`ghp_\`), Slack (\`xox*\`), PEM private keys, and decoded Supabase \`service_role\` JWTs (ignoring \`anon\` keys).
2. **Exposure Probes:** \`/.env\`, \`/.git/HEAD\`, and JS \`sourceMappingURL\` references.
3. **Security Headers & CORS:** CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and wildcard CORS with credentials.
4. **SSRF & Resource Guards:** Blocks loopback, RFC1918, metadata IPs, and redirect-to-private hops.
`;

const LLMS_TXT = `# LaunchGuard
> Zero-install live URL & frontend JS bundle secret/security auditor.

- Web App: /
- Scan API: GET /api/scan?url=https://example.com | POST /api/scan {"url":"https://example.com"}
- OpenAPI: /openapi.json
- Agent Skill: /SKILL.md
- Health: /health
`;

const OPENAPI_JSON = {
  openapi: "3.1.0",
  info: {
    title: "LaunchGuard API",
    version: "0.2.1",
    description: "Zero-install live URL & JS bundle secret/security auditor.",
  },
  paths: {
    "/api/scan": {
      get: {
        summary: "Scan a public URL for frontend secret leaks, exposed files, and security headers",
        parameters: [{ name: "url", in: "query", required: true, schema: { type: "string" } }],
        responses: { "200": { description: "Structured scan report" }, "400": { description: "Invalid or blocked URL" } },
      },
      post: {
        summary: "Scan a public URL via JSON body",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", required: ["url"], properties: { url: { type: "string" } } } } },
        },
        responses: { "200": { description: "Structured scan report" }, "400": { description: "Invalid or blocked URL" } },
      },
    },
    "/health": { get: { summary: "Service health", responses: { "200": { description: "OK" } } } },
  },
};

const HTML_UI = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LaunchGuard — Live URL &amp; JS Bundle Secret Auditor</title>
<style>
  :root {
    --bg: #faf9f6; --surface: #ffffff; --ink: #18181b; --muted: #52525b;
    --border: #e4e4e7; --accent: #0f766e; --accent-hover: #115e59;
    --crit: #dc2626; --high: #ea580c; --med: #d97706; --low: #2563eb; --ok: #15803d;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    background: var(--bg); color: var(--ink); line-height: 1.55;
  }
  .wrap { max-width: 900px; margin: 0 auto; padding: 36px 20px 64px; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 28px; }
  .eyebrow { font-size: 12px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent); }
  h1 { margin: 6px 0 8px; font-size: 32px; letter-spacing: -0.02em; }
  .sub { margin: 0; color: var(--muted); font-size: 16px; max-width: 680px; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 2px rgba(0,0,0,0.03);
  }
  form { display: flex; gap: 10px; flex-wrap: wrap; }
  input[type="url"], input[type="text"] {
    flex: 1 1 320px; padding: 12px 14px; font-size: 15px; border: 1px solid var(--border);
    border-radius: 8px; background: #fff; color: var(--ink);
  }
  button {
    padding: 12px 20px; font-size: 15px; font-weight: 600; border: none; border-radius: 8px;
    background: var(--accent); color: #fff; cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button:disabled { opacity: 0.6; cursor: wait; }
  .samples { margin-top: 10px; font-size: 13px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .chip {
    border: 1px solid var(--border); background: var(--bg); color: var(--ink);
    padding: 4px 11px; border-radius: 999px; cursor: pointer; font-size: 12px; font-weight: 500;
  }
  .chip:hover, .chip.active { border-color: var(--accent); color: var(--accent); background: rgba(15,118,110,0.06); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .stat { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
  .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .stat .val { font-size: 24px; font-weight: 700; margin-top: 2px; }
  .sev-chart { width: 100%; height: 112px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 12px; display: block; }
  .toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
    font-weight: 700; text-transform: uppercase; color: #fff;
  }
  .sev-critical { background: var(--crit); }
  .sev-high { background: var(--high); }
  .sev-medium { background: var(--med); }
  .sev-low { background: var(--low); }
  .sev-info { background: var(--muted); }
  .finding { border-top: 1px solid var(--border); padding: 14px 0; }
  .finding:first-child { border-top: none; padding-top: 0; }
  .finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; color: var(--muted); word-break: break-all; }
  .remed { margin: 6px 0 0; font-size: 14px; color: var(--ink); }
  .err { color: var(--crit); font-weight: 600; }
  footer { margin-top: 32px; font-size: 13px; color: var(--muted); display: flex; gap: 16px; flex-wrap: wrap; }
  footer a { color: var(--accent); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="eyebrow">LaunchGuard v0.2 &middot; Pre-Launch Security &amp; Secret Auditor</div>
    <h1>Check your live URL before launch.</h1>
    <p class="sub">Zero-install scanner for indie apps &amp; Cloudflare Workers. Inspects live HTML, linked JS bundles, <code>/.env</code>, <code>/.git/HEAD</code>, source maps, CORS, and security headers in under 10 seconds.</p>
  </header>

  <section class="card">
    <form id="scan-form">
      <input id="url-input" type="text" placeholder="https://your-app.com" required />
      <button id="scan-btn" type="submit">Run Live Audit</button>
    </form>
    <div class="samples">
      <span>Try live:</span>
      <button type="button" class="chip" data-url="https://example.com">example.com</button>
      <button type="button" class="chip" data-url="https://press.sorcora.com">press.sorcora.com</button>
    </div>
  </section>

  <section id="status-box" class="card" style="display:none;"></section>
  <section id="result-box" style="display:none;"></section>

  <footer>
    <span>API: <code>GET /api/scan?url=...</code></span>
    <a href="/SKILL.md">/SKILL.md</a>
    <a href="/openapi.json">/openapi.json</a>
    <a href="/llms.txt">/llms.txt</a>
    <a href="/health">/health</a>
  </footer>
</div>
<script>
const form = document.getElementById("scan-form");
const input = document.getElementById("url-input");
const btn = document.getElementById("scan-btn");
const statusBox = document.getElementById("status-box");
const resultBox = document.getElementById("result-box");
let currentReport = null;
let activeFilter = "all";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function renderSeveritySvg(summary) {
  const rows = [
    { label: "CRITICAL", val: summary.critical || 0, color: "#dc2626" },
    { label: "HIGH", val: summary.high || 0, color: "#ea580c" },
    { label: "MEDIUM", val: summary.medium || 0, color: "#d97706" },
    { label: "LOW", val: summary.low || 0, color: "#2563eb" }
  ];
  const maxVal = Math.max(1, ...rows.map((r) => r.val));
  return rows.map((r, i) => {
    const y = 14 + i * 23;
    const w = Math.round((r.val / maxVal) * 320);
    return \`<text x="12" y="\${y + 12}" font-size="11" font-family="ui-monospace, monospace" fill="#52525b">\${r.label}</text>\` +
      \`<rect x="92" y="\${y}" width="\${Math.max(4, w)}" height="14" rx="4" fill="\${r.color}" />\` +
      \`<text x="\${100 + Math.max(4, w)}" y="\${y + 12}" font-size="11" font-family="ui-monospace, monospace" fill="#18181b">\${r.val}</text>\`;
  }).join("");
}

function renderFindings() {
  if (!currentReport) return;
  const listEl = document.getElementById("findings-list");
  const filtered = activeFilter === "all"
    ? currentReport.findings
    : currentReport.findings.filter((f) => f.severity === activeFilter);
  listEl.innerHTML = filtered.length === 0
    ? '<p style="color:var(--ok);font-weight:600;margin:0;">No findings in this severity tier.</p>'
    : filtered.map((f) => \`
      <div class="finding">
        <div class="finding-head">
          <span class="badge sev-\${esc(f.severity)}">\${esc(f.severity)}</span>
          <strong>\${esc(f.title)}</strong>
        </div>
        <div class="mono">Source: \${esc(f.source)} &middot; Match: \${esc(f.preview)}</div>
        <p class="remed">\${esc(f.remediation)}</p>
      </div>\`).join("");
}

function copyMarkdownReport() {
  if (!currentReport) return;
  const lines = [
    \`# LaunchGuard Audit: \${currentReport.target}\`,
    \`- **Grade:** \${currentReport.grade} (\${currentReport.score}/100)\`,
    \`- **Findings:** \${currentReport.summary.total} (Critical: \${currentReport.summary.critical}, High: \${currentReport.summary.high}, Medium: \${currentReport.summary.medium}, Low: \${currentReport.summary.low})\`,
    "",
    ...currentReport.findings.map((f) => \`- **[\${f.severity.toUpperCase()}] \${f.title}** — \${f.remediation}\`)
  ];
  navigator.clipboard.writeText(lines.join("\\n"));
  const cpBtn = document.getElementById("copy-md-btn");
  if (cpBtn) { cpBtn.textContent = "Copied!"; setTimeout(() => cpBtn.textContent = "Copy Markdown", 1500); }
}

async function runAudit(url) {
  btn.disabled = true;
  statusBox.style.display = "block";
  statusBox.innerHTML = "Scanning live HTML, JS bundles, exposure probes, and headers for <code>" + esc(url) + "</code>...";
  resultBox.style.display = "none";
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      statusBox.innerHTML = '<span class="err">Scan failed: ' + esc(data.error || res.statusText) + "</span>";
      return;
    }
    currentReport = data;
    activeFilter = "all";
    statusBox.style.display = "none";
    resultBox.style.display = "block";

    resultBox.innerHTML = \`
      <div class="card">
        <div class="grid">
          <div class="stat"><div class="label">Grade</div><div class="val">\${esc(data.grade)} (\${esc(data.score)}/100)</div></div>
          <div class="stat"><div class="label">Findings</div><div class="val">\${esc(data.summary.total)}</div></div>
          <div class="stat"><div class="label">JS Bundles</div><div class="val">\${esc(data.scripts_scanned.length)} / \${esc(data.scripts_discovered)}</div></div>
          <div class="stat"><div class="label">Duration</div><div class="val">\${esc(data.duration_ms)} ms</div></div>
        </div>
        <svg class="sev-chart" viewBox="0 0 460 112" aria-label="Severity breakdown">\${renderSeveritySvg(data.summary)}</svg>
        <div class="mono">Target: \${esc(data.target)} (HTTP \${esc(data.http_status)}, \${esc(data.subrequests_used)} subrequests)</div>
      </div>
      <div class="card">
        <div class="toolbar">
          <h2 style="margin:0;font-size:18px;">Findings &amp; Remediation</h2>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <button type="button" class="chip active" data-sev="all">All</button>
            <button type="button" class="chip" data-sev="critical">Critical</button>
            <button type="button" class="chip" data-sev="high">High</button>
            <button type="button" class="chip" data-sev="medium">Medium</button>
            <button type="button" class="chip" data-sev="low">Low</button>
            <button type="button" class="chip" id="copy-md-btn">Copy Markdown</button>
          </div>
        </div>
        <div id="findings-list"></div>
      </div>\`;

    renderFindings();
    resultBox.querySelectorAll("[data-sev]").forEach((el) => {
      el.addEventListener("click", () => {
        activeFilter = el.dataset.sev;
        resultBox.querySelectorAll("[data-sev]").forEach((b) => b.classList.toggle("active", b.dataset.sev === activeFilter));
        renderFindings();
      });
    });
    document.getElementById("copy-md-btn").addEventListener("click", copyMarkdownReport);
  } catch (e) {
    statusBox.innerHTML = '<span class="err">Network error: ' + esc(e.message || e) + "</span>";
  } finally {
    btn.disabled = false;
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  if (input.value.trim()) runAudit(input.value.trim());
});
document.querySelectorAll(".chip[data-url]").forEach((c) => {
  c.addEventListener("click", () => {
    input.value = c.dataset.url;
    runAudit(c.dataset.url);
  });
});
</script>
</body>
</html>`;

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
        },
      });
    }

    if (pathname === "/" || pathname === "/index.html") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      return new Response(request.method === "HEAD" ? null : HTML_UI, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
          "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
          "X-Frame-Options": "DENY",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "strict-origin-when-cross-origin",
        },
      });
    }

    if (pathname === "/health") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      return jsonResponse({ ok: true, service: "launchguard", version: "1.0.0" });
    }
    if (pathname === "/SKILL.md") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      return new Response(request.method === "HEAD" ? null : SKILL_MD, { status: 200, headers: { "Content-Type": "text/markdown; charset=utf-8", "X-Content-Type-Options": "nosniff" } });
    }
    if (pathname === "/llms.txt") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      return new Response(request.method === "HEAD" ? null : LLMS_TXT, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff" } });
    }
    if (pathname === "/openapi.json") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      return jsonResponse(OPENAPI_JSON, 200);
    }

    if (pathname === "/api/scan") {
      let targetUrl = "";
      if (request.method === "GET") {
        targetUrl = url.searchParams.get("url") || "";
      } else if (request.method === "POST") {
        try {
          const body = await request.json();
          targetUrl = body && typeof body.url === "string" ? body.url : "";
        } catch {
          return jsonResponse({ ok: false, error: "Invalid JSON body. Expected {\"url\": \"https://...\"}" }, 400);
        }
      } else {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or POST." }, 405);
      }

      const result = await runScan(targetUrl);
      return jsonResponse(result, result.status || (result.ok ? 200 : 400));
    }

    if (pathname === "/api/badge.svg") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed. Use GET or HEAD." }, 405);
      }
      const targetUrl = url.searchParams.get("url") || "";
      const result = await runScan(targetUrl);
      if (!result.ok) {
        return jsonResponse(result, result.status || 400);
      }
      const grade = String(result.grade || "?");
      const score = Number(result.score ?? 0);
      const color = grade === "A" || grade === "B" ? "#0f766e" : grade === "C" ? "#d97706" : "#dc2626";
      const label = `${grade} (${score}/100)`;
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="176" height="22" role="img" aria-label="LaunchGuard: ${label}"><rect width="92" height="22" rx="4" fill="#18181b"/><rect x="88" width="88" height="22" rx="4" fill="${color}"/><rect x="88" width="4" height="22" fill="${color}"/><g fill="#fff" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="600"><text x="45" y="15">LaunchGuard</text><text x="132" y="15">${label}</text></g></svg>`;
      return new Response(request.method === "HEAD" ? null : svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }

    return jsonResponse({ ok: false, error: "Not found", endpoints: ["/", "/api/scan", "/api/badge.svg", "/SKILL.md", "/openapi.json", "/llms.txt", "/health"] }, 404);
  },
};
