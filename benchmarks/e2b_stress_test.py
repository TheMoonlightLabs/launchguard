import json, time, urllib.request, urllib.error, statistics

BASE = "https://app-launchguard.sorcora.com"

def req(path, method="GET", body=None):
    url = BASE + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": "LaunchGuard-E2B-Benchmark/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read()
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return resp.status, ms, len(raw), resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        raw = e.read()
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return e.code, ms, len(raw), e.headers.get("Content-Type", "")

def main():
    results = {"target": BASE, "surface_checks": [], "ssrf_and_method_checks": [], "live_scans": []}
    for path in ["/health", "/SKILL.md", "/openapi.json", "/llms.txt", "/api/badge.svg?url=https://example.com"]:
        status, ms, size, ct = req(path)
        results["surface_checks"].append({"path": path, "status": status, "ms": ms, "bytes": size, "content_type": ct})
    neg_cases = [
        ("POST", "/api/scan", {"url": "http://127.0.0.1:8080"}, 400),
        ("POST", "/api/scan", {"url": "http://169.254.169.254/latest/meta-data/"}, 400),
        ("POST", "/api/scan", {"url": "http://localhost./secret"}, 400),
        ("POST", "/api/scan", {"url": "http://internal/admin"}, 400),
        ("POST", "/api/scan", {"url": "ftp://example.com"}, 400),
        ("DELETE", "/api/scan", None, 405),
        ("POST", "/api/badge.svg?url=https://example.com", None, 405),
        ("GET", "/api/badge.svg?url=http://169.254.169.254", None, 400),
    ]
    for method, path, body, expected in neg_cases:
        status, ms, size, ct = req(path, method=method, body=body)
        results["ssrf_and_method_checks"].append({
            "method": method, "path": path, "expected": expected, "actual": status, "passed": status == expected, "ms": ms
        })
    latencies = []
    for u in ["https://example.com", "https://app-launchguard.sorcora.com", "https://press.sorcora.com"]:
        for run in (1, 2):
            status, ms, size, ct = req("/api/scan", method="POST", body={"url": u})
            latencies.append(ms)
            results["live_scans"].append({"url": u, "run": run, "status": status, "ms": ms, "bytes": size})
    results["summary"] = {
        "surface_passed": sum(1 for x in results["surface_checks"] if x["status"] == 200 and x["bytes"] > 0),
        "surface_total": len(results["surface_checks"]),
        "ssrf_passed": sum(1 for x in results["ssrf_and_method_checks"] if x["passed"]),
        "ssrf_total": len(results["ssrf_and_method_checks"]),
        "live_scans_200": sum(1 for x in results["live_scans"] if x["status"] == 200),
        "live_scans_total": len(results["live_scans"]),
        "scan_p50_ms": round(statistics.median(latencies), 1),
        "scan_max_ms": round(max(latencies), 1),
        "zero_5xx": all(x["status"] < 500 for x in results["surface_checks"] + results["live_scans"]) and all(x["actual"] < 500 for x in results["ssrf_and_method_checks"]),
    }
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
