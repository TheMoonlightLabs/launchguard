// LaunchGuard — Deterministic Live URL & JS Bundle Secret/Security Auditor
// Pure ES module compatible with Cloudflare Workers and Node.js 22+.

export const LIMITS = {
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

export function isPrivateOrBlockedHost(hostname) {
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

export function validatePublicUrl(rawUrl) {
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

export function maskSecret(value) {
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

export const SECRET_RULES = [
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

export function scanTextForSecrets(text, sourceLabel) {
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

export function extractNextData(html) {
  if (!html || typeof html !== "string") return "";
  const m = /<script\b[^>]*\bid\s*=\s*["']__NEXT_DATA__["'][^>]*>([\s\S]{1,500000}?)<\/script>/i.exec(html);
  return m ? m[1] : "";
}

export function extractScriptUrls(html, baseUrl) {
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

export function auditSecurityHeaders(headers, finalUrl) {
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

export async function safeFetch(urlString, fetchImpl, budget, opts = {}) {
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

export function computeScoreAndGrade(findings) {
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

export async function runScan(rawUrl, fetchImpl = fetch) {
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
