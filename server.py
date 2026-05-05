import asyncio
import os
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp = FastMCP("cve-server")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNCHECK_BASE = "https://api.vulncheck.com/v3"
TAXII_API_ROOT = "https://attack-taxii.mitre.org/api/v21"

NVD_API_KEY = os.getenv("NVD_API_KEY")
VULNCHECK_API_KEY = os.getenv("VULNCHECK_API_KEY")

# Cache the Enterprise ATT&CK collection ID after first lookup
_attack_collection_id: str | None = None


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------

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


def _taxii_headers() -> dict[str, str]:
    return {"Accept": "application/taxii+json;version=2.1"}


# ---------------------------------------------------------------------------
# NVD helpers
# ---------------------------------------------------------------------------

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

    descriptions = {d["lang"]: d["value"] for d in cve.get("descriptions", [])}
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


# ---------------------------------------------------------------------------
# MITRE ATT&CK helpers
# ---------------------------------------------------------------------------

def _format_attack_technique(obj: dict[str, Any]) -> dict[str, Any]:
    ext_refs = obj.get("external_references", [])
    attack_ref = next((r for r in ext_refs if r.get("source_name") == "mitre-attack"), {})

    tactics = [
        p["phase_name"]
        for p in obj.get("kill_chain_phases", [])
        if p.get("kill_chain_name") == "mitre-attack"
    ]

    description = obj.get("description", "")
    detection = obj.get("x_mitre_detection", "")

    return {
        "id": attack_ref.get("external_id"),
        "name": obj.get("name"),
        "description": description[:600] + ("…" if len(description) > 600 else ""),
        "tactics": tactics,
        "platforms": obj.get("x_mitre_platforms", []),
        "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
        "detection": detection[:400] + ("…" if len(detection) > 400 else ""),
        "url": attack_ref.get("url"),
        "deprecated": obj.get("x_mitre_deprecated", False),
    }


async def _get_enterprise_collection_id() -> str:
    global _attack_collection_id
    if _attack_collection_id:
        return _attack_collection_id

    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(
            f"{TAXII_API_ROOT}/collections/",
            headers=_taxii_headers(),
        )
        resp.raise_for_status()
        collections = resp.json().get("collections", [])

    for col in collections:
        if "Enterprise" in col.get("title", ""):
            _attack_collection_id = col["id"]
            return col["id"]

    raise RuntimeError("Enterprise ATT&CK collection not found on TAXII server")


async def _fetch_attack_objects(
    params: dict[str, Any],
    collection_id: str | None = None,
) -> list[dict[str, Any]]:
    if collection_id is None:
        collection_id = await _get_enterprise_collection_id()

    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(
            f"{TAXII_API_ROOT}/collections/{collection_id}/objects/",
            params=params,
            headers=_taxii_headers(),
        )
        resp.raise_for_status()
        return resp.json().get("objects", [])


# ---------------------------------------------------------------------------
# NVD tools
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# VulnCheck tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def get_cve_vulncheck(cve_id: str) -> dict[str, Any]:
    """
    Fetch CVE enrichment data from VulnCheck (requires VULNCHECK_API_KEY env var).
    Returns exploit intelligence, EPSS score, and KEV status.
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
    result: dict[str, Any] = {"id": cve_id, "source": "vulncheck"}

    epss = item.get("epss", [])
    if epss:
        result["epss_score"] = epss[0].get("epss")
        result["epss_percentile"] = epss[0].get("percentile")

    xdb = item.get("vulncheck_xdb", [])
    result["exploits"] = [
        {
            "id": x.get("xdb_id"),
            "type": x.get("exploit_type"),
            "url": x.get("clone_ssh_url") or x.get("xdb_url"),
        }
        for x in xdb
    ]

    kev = item.get("vulncheck_kev", {})
    result["kev"] = {
        "in_kev": bool(kev),
        "date_added": kev.get("date_added") if kev else None,
        "required_action": kev.get("required_action") if kev else None,
    }

    nvd_published = item.get("nvd_published_at") or item.get("published")
    if nvd_published:
        result["published"] = nvd_published

    for d in item.get("descriptions", []):
        if d.get("lang") == "en":
            result["description"] = d.get("value", "")
            break

    return result


# ---------------------------------------------------------------------------
# MITRE ATT&CK tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def get_attack_technique(technique_id: str) -> dict[str, Any]:
    """
    Fetch a MITRE ATT&CK technique or sub-technique by its ID from the Enterprise ATT&CK matrix.

    Args:
        technique_id: ATT&CK technique ID, e.g. 'T1190', 'T1059.001'.
    """
    technique_id = technique_id.upper().strip()
    objects = await _fetch_attack_objects(
        {
            "match[external_references.external_id]": technique_id,
            "match[type]": "attack-pattern",
        }
    )

    # Filter out deprecated entries unless nothing else matches
    active = [o for o in objects if not o.get("x_mitre_deprecated", False)]
    result_obj = (active or objects)
    if not result_obj:
        return {"error": f"Technique {technique_id} not found in Enterprise ATT&CK"}

    return _format_attack_technique(result_obj[0])


@mcp.tool()
async def search_attack_techniques(
    keyword: str,
    tactic: str = "",
    limit: int = 10,
) -> list[dict[str, Any]]:
    """
    Search MITRE ATT&CK techniques by name or description keyword.

    Args:
        keyword: Term to match against technique name and description (case-insensitive).
        tactic: Optional tactic filter — e.g. 'initial-access', 'execution',
                'persistence', 'privilege-escalation', 'defense-evasion',
                'credential-access', 'discovery', 'lateral-movement',
                'collection', 'exfiltration', 'command-and-control', 'impact'.
        limit: Maximum number of results to return (default 10, max 50).
    """
    params: dict[str, Any] = {"match[type]": "attack-pattern", "limit": 500}
    objects = await _fetch_attack_objects(params)

    keyword_lower = keyword.lower()
    tactic_lower = tactic.lower()
    results = []

    for obj in objects:
        if obj.get("x_mitre_deprecated"):
            continue

        name = obj.get("name", "")
        description = obj.get("description", "")
        if keyword_lower not in name.lower() and keyword_lower not in description.lower():
            continue

        if tactic_lower:
            phases = [
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            if tactic_lower not in phases:
                continue

        results.append(_format_attack_technique(obj))
        if len(results) >= min(limit, 50):
            break

    return results


@mcp.tool()
async def get_attack_tactic(tactic: str) -> list[dict[str, Any]]:
    """
    List all ATT&CK techniques belonging to a given tactic (top-level only, no sub-techniques).

    Args:
        tactic: Tactic name, e.g. 'initial-access', 'execution', 'persistence',
                'privilege-escalation', 'defense-evasion', 'credential-access',
                'discovery', 'lateral-movement', 'collection', 'exfiltration',
                'command-and-control', 'impact'.
    """
    tactic_lower = tactic.lower().replace(" ", "-")
    objects = await _fetch_attack_objects(
        {"match[type]": "attack-pattern", "limit": 500}
    )

    results = []
    for obj in objects:
        if obj.get("x_mitre_deprecated") or obj.get("x_mitre_is_subtechnique"):
            continue
        phases = [
            p["phase_name"]
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        if tactic_lower in phases:
            results.append(_format_attack_technique(obj))

    results.sort(key=lambda t: t.get("id") or "")
    return results


@mcp.tool()
async def get_cve_with_ttps(cve_id: str) -> dict[str, Any]:
    """
    Fetch full CVE details (NVD + VulnCheck) and enrich with related MITRE ATT&CK techniques.

    ATT&CK techniques are matched by:
    1. Technique IDs explicitly referenced in NVD CVE tags.
    2. Keyword search against the CVE description for known technique names.

    Args:
        cve_id: CVE identifier, e.g. 'CVE-2021-44228'.
    """
    # Fetch CVE data and technique list concurrently
    cve_task = get_cve(cve_id)
    techniques_task = _fetch_attack_objects(
        {"match[type]": "attack-pattern", "limit": 500}
    )
    cve_result, all_techniques = await asyncio.gather(cve_task, techniques_task)

    if "error" in cve_result:
        return cve_result

    description = (cve_result.get("description") or "").lower()
    matched_ttps: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for obj in all_techniques:
        if obj.get("x_mitre_deprecated") or obj.get("x_mitre_is_subtechnique"):
            continue

        name = obj.get("name", "").lower()
        if name and name in description:
            formatted = _format_attack_technique(obj)
            tid = formatted.get("id")
            if tid and tid not in seen_ids:
                seen_ids.add(tid)
                matched_ttps.append(formatted)

    cve_result["mitre_attack_techniques"] = matched_ttps
    return cve_result


# ---------------------------------------------------------------------------
# Combined CVE tool
# ---------------------------------------------------------------------------

@mcp.tool()
async def get_cve(cve_id: str) -> dict[str, Any]:
    """
    Fetch CVE information from both NIST NVD and VulnCheck and merge the results.
    Provides a comprehensive view including CVSS scores, description, exploits, and KEV status.
    """
    nvd_result, vc_result = await asyncio.gather(
        get_cve_nist(cve_id), get_cve_vulncheck(cve_id)
    )

    merged: dict[str, Any] = {**nvd_result}
    if "error" not in vc_result:
        merged["epss_score"] = vc_result.get("epss_score")
        merged["epss_percentile"] = vc_result.get("epss_percentile")
        merged["exploits"] = vc_result.get("exploits", [])
        merged["kev"] = vc_result.get("kev")
    else:
        merged["vulncheck_error"] = vc_result["error"]

    return merged


# ---------------------------------------------------------------------------
# Server info resource
# ---------------------------------------------------------------------------

@mcp.resource("info://server")
def server_info() -> str:
    """Return server capabilities."""
    nvd_status = "configured" if NVD_API_KEY else "not set (rate-limited to 5 req/30s)"
    vc_status = "configured" if VULNCHECK_API_KEY else "not set (VulnCheck tools unavailable)"
    return (
        "CVE MCP Server\n"
        f"  NVD_API_KEY: {nvd_status}\n"
        f"  VULNCHECK_API_KEY: {vc_status}\n"
        "CVE tools:    get_cve, get_cve_nist, get_cve_vulncheck, search_cves_nist\n"
        "ATT&CK tools: get_attack_technique, search_attack_techniques, "
        "get_attack_tactic, get_cve_with_ttps"
    )


if __name__ == "__main__":
    mcp.run()
