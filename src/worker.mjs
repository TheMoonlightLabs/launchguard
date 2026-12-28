import { runScan } from "./scanner.mjs";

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
