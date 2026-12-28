/**
 * LaunchGuard — Native Pi Extension
 * Exposes `launchguard_scan` tool to audit live web app URLs and JS bundles
 * for exposed secrets, source maps, security headers, and SSRF vulnerabilities via app-launchguard.sorcora.com.
 * Uses child_process with curl to ensure container proxy-safe execution.
 */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export async function runLaunchGuardScan(targetUrl, launchGuardBaseUrl = 'https://app-launchguard.sorcora.com') {
  const endpoint = `${launchGuardBaseUrl.replace(/\/+$/, '')}/api/scan`;
  const body = JSON.stringify({ url: targetUrl });
  const args = [
    '-sS',
    '--max-time', '15',
    '-X', 'POST',
    '-H', 'Content-Type: application/json',
    '-d', body,
    endpoint
  ];

  try {
    const { stdout } = await execFileAsync('curl', args);
    const data = JSON.parse(stdout);
    return data;
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
}

export default function (pi) {
  pi.registerTool({
    name: 'launchguard_scan',
    description: 'Audit a live web app or API URL for secret exposure, security headers (CSP, HSTS, X-Frame-Options), .env/.git leaks, and JS bundle risks via LaunchGuard (app-launchguard.sorcora.com).',
    parameters: {
      type: 'object',
      properties: {
        target_url: {
          type: 'string',
          description: 'Live URL to audit (e.g. https://app-pi-hub.sorcora.com)',
        },
        min_score: {
          type: 'number',
          description: 'Optional minimum acceptable security score (0-100, fails check if score is below this)',
        },
      },
      required: ['target_url'],
    },
    async execute({ target_url, min_score }) {
      const scan = await runLaunchGuardScan(target_url);
      if (!scan.ok) {
        return {
          ok: false,
          error: `LaunchGuard audit failed: ${scan.error || 'Unknown error'}`,
        };
      }

      const score = scan.score;
      const grade = scan.grade;
      let meetsScore = true;
      if (min_score !== undefined && score !== undefined && score < min_score) {
        meetsScore = false;
      }

      return {
        ok: true,
        target: scan.target,
        http_status: scan.http_status,
        score,
        grade,
        meets_min_score: meetsScore,
        findings_summary: scan.summary,
        findings_count: scan.findings ? scan.findings.length : 0,
        top_findings: scan.findings ? scan.findings.slice(0, 5) : [],
        duration_ms: scan.duration_ms,
      };
    },
  });
}
