import os
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp = FastMCP("cve-server")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNCHECK_BASE = "https://api.vulncheck.com/v3"

NVD_API_KEY = os.getenv("NVD_API_KEY")
VULNCHECK_API_KEY = os.getenv("VULNCHECK_API_KEY")


def _nvd_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    return headers


def _vulncheck_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if VULNCHECK_API_KEY:
        headers["Authorization"] = f"Bearer {VULNCHECK_API_KEY}"
    return headers


def _format_nvd_cve(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", {})
    metrics = cve.get("metrics", {})

    cvss_score = None
    cvss_vector = None
    severity = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            cvss_score = data.get("baseScore")
            cvss_vector = data.get("vectorString")
            severity = entries[0].get("baseSeverity") or data.get("baseSeverity")
            break

    descriptions = {
        d["lang"]: d["value"] for d in cve.get("descriptions", [])
    }
    references = [r["url"] for r in cve.get("references", [])]
    weaknesses = [
        d["value"]
        for w in cve.get("weaknesses", [])
        for d in w.get("description", [])
        if d.get("lang") == "en"
    ]

    return {
        "id": cve.get("id"),
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "description": descriptions.get("en", ""),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "severity": severity,
        "weaknesses": weaknesses,
        "references": references[:10],
    }


@mcp.tool()
async def get_cve_nist(cve_id: str) -> dict[str, Any]:
    """Fetch details for a single CVE from the NIST NVD (e.g. CVE-2021-44228)."""
    cve_id = cve_id.upper().strip()
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(
            NVD_BASE, params={"cveId": cve_id}, headers=_nvd_headers()
        )
        resp.raise_for_status()
        data = resp.json()

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        return {"error": f"CVE {cve_id} not found in NVD"}

    return _format_nvd_cve(vulnerabilities[0])


@mcp.tool()
async def search_cves_nist(
    keyword: str,
    results_per_page: int = 10,
    severity: str = "",
) -> list[dict[str, Any]]:
    """
    Search CVEs in NIST NVD by keyword.

    Args:
        keyword: Search term (e.g. 'log4j', 'apache', 'buffer overflow').
        results_per_page: Number of results to return (max 100).
        severity: Filter by CVSS severity — LOW, MEDIUM, HIGH, or CRITICAL (optional).
    """
    params: dict[str, Any] = {
        "keywordSearch": keyword,
        "resultsPerPage": min(results_per_page, 100),
    }
    if severity:
        params["cvssV3Severity"] = severity.upper()

    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(NVD_BASE, params=params, headers=_nvd_headers())
        resp.raise_for_status()
        data = resp.json()

    return [_format_nvd_cve(v) for v in data.get("vulnerabilities", [])]


@mcp.tool()
async def get_cve_vulncheck(cve_id: str) -> dict[str, Any]:
    """
    Fetch CVE enrichment data from VulnCheck (requires VULNCHECK_API_KEY env var).
    Returns exploit intelligence, affected packages, and EPSS score alongside NVD data.
    """
    if not VULNCHECK_API_KEY:
        return {"error": "VULNCHECK_API_KEY environment variable is not set"}

    cve_id = cve_id.upper().strip()
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(
            f"{VULNCHECK_BASE}/index/nist-nvd2",
            params={"cve": cve_id},
            headers=_vulncheck_headers(),
        )
        resp.raise_for_status()
        data = resp.json()

    items = data.get("data", [])
    if not items:
        return {"error": f"CVE {cve_id} not found in VulnCheck"}

    item = items[0]
    result: dict[str, Any] = {
        "id": cve_id,
        "source": "vulncheck",
    }

    # EPSS score
    epss = item.get("epss", [])
    if epss:
        result["epss_score"] = epss[0].get("epss")
        result["epss_percentile"] = epss[0].get("percentile")

    # Exploit references
    xdb = item.get("vulncheck_xdb", [])
    result["exploits"] = [
        {
            "id": x.get("xdb_id"),
            "type": x.get("exploit_type"),
            "url": x.get("clone_ssh_url") or x.get("xdb_url"),
        }
        for x in xdb
    ]

    # KEV (Known Exploited Vulnerability) status
    kev = item.get("vulncheck_kev", {})
    result["kev"] = {
        "in_kev": bool(kev),
        "date_added": kev.get("date_added") if kev else None,
        "required_action": kev.get("required_action") if kev else None,
    }

    # NVD base data if present
    nvd = item.get("nvd_published_at") or item.get("published")
    if nvd:
        result["published"] = nvd

    descriptions = item.get("descriptions", [])
    for d in descriptions:
        if d.get("lang") == "en":
            result["description"] = d.get("value", "")
            break

    return result


@mcp.tool()
async def get_cve(cve_id: str) -> dict[str, Any]:
    """
    Fetch CVE information from both NIST NVD and VulnCheck and merge the results.
    Provides a comprehensive view including CVSS scores, description, exploits, and KEV status.
    """
    import asyncio

    nvd_task = get_cve_nist(cve_id)
    vc_task = get_cve_vulncheck(cve_id)
    nvd_result, vc_result = await asyncio.gather(nvd_task, vc_task)

    merged: dict[str, Any] = {**nvd_result}
    if "error" not in vc_result:
        merged["epss_score"] = vc_result.get("epss_score")
        merged["epss_percentile"] = vc_result.get("epss_percentile")
        merged["exploits"] = vc_result.get("exploits", [])
        merged["kev"] = vc_result.get("kev")
    else:
        merged["vulncheck_error"] = vc_result["error"]

    return merged


@mcp.resource("info://server")
def server_info() -> str:
    """Return server capabilities."""
    nvd_key_status = "configured" if NVD_API_KEY else "not set (rate-limited to 5 req/30s)"
    vc_key_status = "configured" if VULNCHECK_API_KEY else "not set (VulnCheck tools unavailable)"
    return (
        "CVE MCP Server\n"
        f"  NVD_API_KEY: {nvd_key_status}\n"
        f"  VULNCHECK_API_KEY: {vc_key_status}\n"
        "Tools: get_cve, get_cve_nist, get_cve_vulncheck, search_cves_nist"
    )


if __name__ == "__main__":
    mcp.run()
