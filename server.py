import asyncio
import io
import json
import os
import re
from typing import Any

import httpx
import pdfplumber
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp = FastMCP("cve-server")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNCHECK_BASE = "https://api.vulncheck.com/v3"
TAXII_API_ROOT = "https://attack-taxii.mitre.org/api/v21"

NVD_API_KEY = os.getenv("NVD_API_KEY")
VULNCHECK_API_KEY = os.getenv("VULNCHECK_API_KEY")
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
WORLDMONITOR_API_KEY = os.getenv("WORLDMONITOR_API_KEY")

_attack_collection_id: str | None = None
_tactics_cache: dict[str, dict[str, Any]] = {}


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


async def _get_tactics_map() -> dict[str, dict[str, Any]]:
    """Returns mapping from phase shortname (e.g. 'initial-access') to {id, name, url}."""
    global _tactics_cache
    if _tactics_cache:
        return _tactics_cache

    objects = await _fetch_attack_objects({"match[type]": "x-mitre-tactic"})
    for obj in objects:
        shortname = obj.get("x_mitre_shortname", "")
        if not shortname:
            continue
        ext_refs = obj.get("external_references", [])
        attack_ref = next(
            (r for r in ext_refs if r.get("source_name") == "mitre-attack"), {}
        )
        _tactics_cache[shortname] = {
            "id": attack_ref.get("external_id", shortname),
            "name": obj.get("name", shortname),
            "url": attack_ref.get("url", ""),
        }

    return _tactics_cache


# ---------------------------------------------------------------------------
# Attack graph helpers
# ---------------------------------------------------------------------------

_NODE_COLORS: dict[str, tuple[str, str]] = {
    "cve":          ("#e74c3c", "#ffffff"),
    "technique":    ("#2980b9", "#ffffff"),
    "subtechnique": ("#5dade2", "#ffffff"),
    "tactic":       ("#27ae60", "#ffffff"),
    "weakness":     ("#8e44ad", "#ffffff"),
}


def _safe_id(text: str) -> str:
    """Convert any string to a safe alphanumeric identifier."""
    return re.sub(r"[^A-Za-z0-9]", "_", text)


def _build_mermaid(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    title: str = "",
) -> str:
    lines: list[str] = ["graph LR"]
    lines += [
        "    classDef cve fill:#e74c3c,stroke:#c0392b,color:#fff,font-weight:bold",
        "    classDef technique fill:#2980b9,stroke:#1a5276,color:#fff",
        "    classDef subtechnique fill:#5dade2,stroke:#2980b9,color:#fff",
        "    classDef tactic fill:#27ae60,stroke:#1e8449,color:#fff,font-weight:bold",
        "    classDef weakness fill:#8e44ad,stroke:#6c3483,color:#fff",
        "",
    ]
    if title:
        lines.append(f"    %% {title}")
        lines.append("")

    for node in nodes:
        nid = _safe_id(node["id"])
        label = node["label"].replace('"', "'")
        ntype = node.get("type", "technique")
        lines.append(f'    {nid}["{label}"]:::{ntype}')

    lines.append("")

    for edge in edges:
        src = _safe_id(edge["source"])
        dst = _safe_id(edge["target"])
        lbl = edge.get("label", "")
        if lbl:
            lines.append(f"    {src} -->|{lbl}| {dst}")
        else:
            lines.append(f"    {src} --> {dst}")

    return "\n".join(lines)


def _build_dot(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    title: str = "attack_graph",
) -> str:
    gid = _safe_id(title)
    lines: list[str] = [
        f'digraph {gid} {{',
        '    rankdir=LR;',
        '    graph [fontname="Arial" bgcolor="#f8f9fa"];',
        '    node [shape=box style="filled,rounded" fontname="Arial" '
        'margin="0.3,0.1" fontsize=11];',
        '    edge [fontname="Arial" fontsize=9 color="#555555"];',
        "",
    ]

    for node in nodes:
        nid = _safe_id(node["id"])
        label = node["label"].replace('"', "'").replace("\n", "\\n")
        ntype = node.get("type", "technique")
        fill, font = _NODE_COLORS.get(ntype, ("#cccccc", "#000000"))
        lines.append(
            f'    {nid} [label="{label}" fillcolor="{fill}" fontcolor="{font}"];'
        )

    lines.append("")

    for edge in edges:
        src = _safe_id(edge["source"])
        dst = _safe_id(edge["target"])
        lbl = edge.get("label", "")
        if lbl:
            lines.append(f'    {src} -> {dst} [label="{lbl}"];')
        else:
            lines.append(f"    {src} -> {dst};")

    lines.append("}")
    return "\n".join(lines)


def _make_cve_node(cve: dict[str, Any]) -> dict[str, Any]:
    cve_id = cve.get("id", "CVE")
    severity = (cve.get("severity") or "").upper()
    score = cve.get("cvss_score", "N/A")
    desc_short = (cve.get("description") or "")[:55].rstrip()
    label = f"{cve_id}<br/>CVSS {score} {severity}<br/>{desc_short}..."
    return {"id": cve_id, "label": label, "type": "cve", "metadata": cve}


def _make_technique_node(tech: dict[str, Any]) -> dict[str, Any]:
    tid = tech.get("id", "T?")
    name = tech.get("name", "")
    ntype = "subtechnique" if tech.get("is_subtechnique") else "technique"
    label = f"{tid}<br/>{name}"
    return {"id": tid, "label": label, "type": ntype, "metadata": tech}


def _make_tactic_node(tactic_info: dict[str, Any]) -> dict[str, Any]:
    tid = tactic_info.get("id", "TA?")
    name = tactic_info.get("name", tid)
    label = f"{tid}<br/>{name}"
    return {"id": tid, "label": label, "type": "tactic", "metadata": tactic_info}


def _make_weakness_node(cwe: str) -> dict[str, Any]:
    return {"id": cwe, "label": f"{cwe}<br/>Weakness", "type": "weakness", "metadata": {"id": cwe}}


def _match_techniques(
    description: str, all_technique_objects: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Match ATT&CK techniques whose name appears in the CVE description."""
    desc_lower = description.lower()
    matched: list[dict[str, Any]] = []
    seen: set[str] = set()
    for obj in all_technique_objects:
        if obj.get("x_mitre_deprecated") or obj.get("x_mitre_is_subtechnique"):
            continue
        name = obj.get("name", "").lower()
        if name and name in desc_lower:
            tech = _format_attack_technique(obj)
            tid = tech.get("id")
            if tid and tid not in seen:
                seen.add(tid)
                matched.append(tech)
    return matched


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
# MITRE ATT&CK tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def get_attack_technique(technique_id: str) -> dict[str, Any]:
    """
    Fetch a MITRE ATT&CK technique or sub-technique by its ID.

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

    active = [o for o in objects if not o.get("x_mitre_deprecated", False)]
    result_obj = active or objects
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
    List all ATT&CK techniques for a given tactic (top-level only, no sub-techniques).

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

    Args:
        cve_id: CVE identifier, e.g. 'CVE-2021-44228'.
    """
    cve_result, all_techniques = await asyncio.gather(
        get_cve(cve_id),
        _fetch_attack_objects({"match[type]": "attack-pattern", "limit": 500}),
    )

    if "error" in cve_result:
        return cve_result

    cve_result["mitre_attack_techniques"] = _match_techniques(
        cve_result.get("description") or "", all_techniques
    )
    return cve_result


# ---------------------------------------------------------------------------
# Attack graph tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def build_attack_graph(cve_id: str) -> dict[str, Any]:
    """
    Build an attack graph for a CVE mapping the chain:
      CVE → CWE weaknesses + ATT&CK Techniques → Tactics

    Returns structured graph data (nodes/edges) plus two ready-to-render diagrams:
      - mermaid: paste into any Mermaid renderer (GitHub, GitLab, mermaid.live)
      - dot: render with Graphviz: dot -Tsvg graph.dot > graph.svg

    Node types and colours:
      CVE (red) → Technique (blue) → Tactic (green)
      CVE (red) → Weakness/CWE (purple)

    Args:
        cve_id: CVE identifier, e.g. 'CVE-2021-44228'.
    """
    cve_result, all_techniques, tactics_map = await asyncio.gather(
        get_cve(cve_id),
        _fetch_attack_objects({"match[type]": "attack-pattern", "limit": 500}),
        _get_tactics_map(),
    )

    if "error" in cve_result:
        return cve_result

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_node(n: dict[str, Any]) -> None:
        if n["id"] not in seen_ids:
            seen_ids.add(n["id"])
            nodes.append(n)

    cve_nid = cve_result["id"]
    add_node(_make_cve_node(cve_result))

    # CWE weakness nodes
    for cwe in cve_result.get("weaknesses", []):
        if cwe.startswith("CWE-"):
            add_node(_make_weakness_node(cwe))
            edges.append({"source": cve_nid, "target": cwe, "label": "weakness"})

    # ATT&CK technique nodes matched from description
    matched_techniques = _match_techniques(
        cve_result.get("description") or "", all_techniques
    )
    for tech in matched_techniques:
        tid = tech["id"]
        add_node(_make_technique_node(tech))
        edges.append({"source": cve_nid, "target": tid, "label": "exploits via"})

        for phase in tech.get("tactics", []):
            tactic_info = tactics_map.get(phase, {"id": phase, "name": phase})
            tactic_id = tactic_info.get("id", phase)
            add_node(_make_tactic_node({**tactic_info, "id": tactic_id}))
            tactic_edge = {"source": tid, "target": tactic_id, "label": ""}
            if tactic_edge not in edges:
                edges.append(tactic_edge)

    return {
        "cve_id": cve_nid,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "techniques_matched": [t["id"] for t in matched_techniques],
        "mermaid": _build_mermaid(nodes, edges, title=f"Attack graph: {cve_nid}"),
        "dot": _build_dot(nodes, edges, title=f"attack_graph_{_safe_id(cve_nid)}"),
    }


@mcp.tool()
async def build_multi_cve_graph(cve_ids: list[str]) -> dict[str, Any]:
    """
    Build a combined attack graph for multiple CVEs showing shared and distinct TTPs.
    Useful for threat campaign analysis — techniques used by more than one CVE are
    highlighted in the returned 'shared_techniques' map.

    Returns structured graph data plus Mermaid and Graphviz DOT diagrams.

    Args:
        cve_ids: List of CVE IDs (max 10), e.g. ['CVE-2021-44228', 'CVE-2021-45046'].
    """
    if len(cve_ids) > 10:
        return {"error": "Maximum 10 CVEs per graph"}

    cve_ids_clean = [c.upper().strip() for c in cve_ids]

    results = await asyncio.gather(
        *[get_cve(cid) for cid in cve_ids_clean],
        _fetch_attack_objects({"match[type]": "attack-pattern", "limit": 500}),
        _get_tactics_map(),
    )

    all_techniques: list[dict[str, Any]] = results[-2]  # type: ignore[assignment]
    tactics_map: dict[str, Any] = results[-1]  # type: ignore[assignment]
    cve_results: list[dict[str, Any]] = list(results[:-2])  # type: ignore[assignment]

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    technique_to_cves: dict[str, list[str]] = {}

    def add_node(n: dict[str, Any]) -> None:
        if n["id"] not in seen_ids:
            seen_ids.add(n["id"])
            nodes.append(n)

    for cve_result in cve_results:
        if "error" in cve_result:
            continue

        cve_nid = cve_result["id"]
        add_node(_make_cve_node(cve_result))

        for tech in _match_techniques(
            cve_result.get("description") or "", all_techniques
        ):
            tid = tech["id"]
            add_node(_make_technique_node(tech))
            edge = {"source": cve_nid, "target": tid, "label": ""}
            if edge not in edges:
                edges.append(edge)
            technique_to_cves.setdefault(tid, []).append(cve_nid)

            for phase in tech.get("tactics", []):
                tactic_info = tactics_map.get(phase, {"id": phase, "name": phase})
                tactic_id = tactic_info.get("id", phase)
                add_node(_make_tactic_node({**tactic_info, "id": tactic_id}))
                tactic_edge = {"source": tid, "target": tactic_id, "label": ""}
                if tactic_edge not in edges:
                    edges.append(tactic_edge)

    shared_techniques = {
        tid: cves for tid, cves in technique_to_cves.items() if len(cves) > 1
    }

    label_ids = cve_ids_clean[:3]
    title = "Campaign: " + ", ".join(label_ids)
    if len(cve_ids_clean) > 3:
        title += f" (+{len(cve_ids_clean) - 3} more)"

    return {
        "cve_ids": cve_ids_clean,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "shared_techniques": shared_techniques,
        "mermaid": _build_mermaid(nodes, edges, title=title),
        "dot": _build_dot(nodes, edges, title="multi_cve_attack_graph"),
    }


# ---------------------------------------------------------------------------
# IOC extraction helpers
# ---------------------------------------------------------------------------

# Compiled IOC patterns — order matters: longer hashes before shorter ones
_RE_SHA512  = re.compile(r'\b[0-9a-fA-F]{128}\b')
_RE_SHA256  = re.compile(r'\b[0-9a-fA-F]{64}\b')
_RE_SHA1    = re.compile(r'\b[0-9a-fA-F]{40}\b')
_RE_MD5     = re.compile(r'\b[0-9a-fA-F]{32}\b')
_RE_IPV4    = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
_RE_IPV6    = re.compile(
    r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
    r'|(?:[0-9a-fA-F]{1,4}:){1,7}:'
    r'|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}'
)
_RE_URL     = re.compile(r'https?://[^\s<>"\')\]]+')
_RE_DOMAIN  = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|net|org|edu|gov|mil|io|co|uk|de|fr|ru|cn|info|biz'
    r'|onion|xyz|top|app|dev|cloud|site|tech|media|store|shop)\b',
    re.IGNORECASE,
)
_RE_EMAIL   = re.compile(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b')
_RE_CVE     = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.IGNORECASE)
_RE_REGISTRY = re.compile(
    r'\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU'
    r'|HKEY_CLASSES_ROOT|HKCR|HKEY_USERS|HKU'
    r'|HKEY_CURRENT_CONFIG|HKCC)\\[^\s"\'<>\n]+',
    re.IGNORECASE,
)

# Private / non-routable IPv4 ranges to exclude
_PRIVATE_IP = re.compile(
    r'^(?:10\.\d+\.\d+\.\d+'
    r'|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+'
    r'|192\.168\.\d+\.\d+'
    r'|127\.\d+\.\d+\.\d+'
    r'|0\.0\.0\.0'
    r'|255\.255\.255\.255)$'
)

# Version-number-like patterns that match the IPv4 regex but aren't IPs
_VERSION_LIKE = re.compile(r'^\d+\.\d+\.\d+\.\d+$')


def _refang(text: str) -> str:
    """Normalise defanged IOCs common in threat reports."""
    text = re.sub(r'hxxps?', lambda m: m.group().replace('xx', 'tt'), text, flags=re.IGNORECASE)
    text = re.sub(r'\[\.\]|\(\.\)', '.', text)
    text = re.sub(r'\[://\]', '://', text)
    return text


def _extract_iocs(text: str) -> dict[str, list[str]]:
    """Run all IOC patterns against plain text and return deduplicated results."""
    text = _refang(text)

    # Extract hashes in length order so sha256 hits don't bleed into sha512 etc.
    sha512  = sorted({m for m in _RE_SHA512.findall(text)})
    # Remove sha512 matches before looking for sha256 to avoid false overlaps
    text_no512 = _RE_SHA512.sub(' ', text)
    sha256  = sorted({m for m in _RE_SHA256.findall(text_no512)})
    text_no256 = _RE_SHA256.sub(' ', text_no512)
    sha1    = sorted({m for m in _RE_SHA1.findall(text_no256)})
    text_no1 = _RE_SHA1.sub(' ', text_no256)
    md5     = sorted({m for m in _RE_MD5.findall(text_no1)})

    raw_ips = _RE_IPV4.findall(text)
    ips = sorted({
        ip for ip in raw_ips
        if not _PRIVATE_IP.match(ip) and not _VERSION_LIKE.match(ip)
    })

    ipv6    = sorted({m for m in _RE_IPV6.findall(text) if '::' not in m or m.count(':') >= 2})
    urls    = sorted({m.rstrip('.,;') for m in _RE_URL.findall(text)})
    emails  = sorted({m for m in _RE_EMAIL.findall(text)})
    cves    = sorted({m.upper() for m in _RE_CVE.findall(text)})
    domains = sorted({
        m.lower() for m in _RE_DOMAIN.findall(text)
        # Exclude domains that are just parts of already-found URLs or emails
        if not any(m.lower() in u for u in urls)
        and not any(m.lower() in e for e in emails)
    })
    registry = sorted({m for m in _RE_REGISTRY.findall(text)})

    return {
        "ipv4":          ips,
        "ipv6":          ipv6,
        "urls":          urls,
        "domains":       domains,
        "emails":        emails,
        "md5":           md5,
        "sha1":          sha1,
        "sha256":        sha256,
        "sha512":        sha512,
        "cves":          cves,
        "registry_keys": registry,
    }


def _ioc_summary(iocs: dict[str, list[str]]) -> dict[str, int]:
    return {k: len(v) for k, v in iocs.items() if v}


async def _fetch_text_from_url(url: str) -> tuple[str, str]:
    """
    Fetch a URL and return (plain_text, detected_type).
    detected_type is 'pdf' or 'html'.
    """
    async with httpx.AsyncClient(
        timeout=60,
        follow_redirects=True,
        headers={"User-Agent": "Mozilla/5.0 (compatible; IOC-Extractor/1.0)"},
    ) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "").lower()

    if "pdf" in content_type or url.lower().endswith(".pdf"):
        with pdfplumber.open(io.BytesIO(resp.content)) as pdf:
            text = "\n".join(page.extract_text() or "" for page in pdf.pages)
        return text, "pdf"

    soup = BeautifulSoup(resp.text, "lxml")
    for tag in soup(["script", "style", "noscript", "head"]):
        tag.decompose()
    return soup.get_text(separator=" ", strip=True), "html"


# ---------------------------------------------------------------------------
# IOC extraction tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def extract_iocs_from_url(url: str) -> dict[str, Any]:
    """
    Fetch a URL (webpage or PDF report) and extract all Indicators of Compromise (IOCs).

    Handles defanged IOCs common in threat reports (hxxp, [.], (.) notation).
    Automatically detects PDF vs HTML content via Content-Type header.

    Extracted IOC types:
      ipv4, ipv6, urls, domains, emails,
      md5, sha1, sha256, sha512, cves, registry_keys

    Args:
        url: Full URL of the webpage or PDF, e.g. a threat report on any domain.
    """
    try:
        text, source_type = await _fetch_text_from_url(url)
    except httpx.HTTPStatusError as e:
        return {"error": f"HTTP {e.response.status_code} fetching {url}"}
    except Exception as e:
        return {"error": str(e)}

    iocs = _extract_iocs(text)
    return {
        "source": url,
        "source_type": source_type,
        "summary": _ioc_summary(iocs),
        "iocs": iocs,
    }


@mcp.tool()
async def extract_iocs_from_file(file_path: str) -> dict[str, Any]:
    """
    Extract IOCs from a local file — PDF or plain text (e.g. a saved threat report).

    Handles defanged IOCs (hxxp, [.], (.) notation).

    Extracted IOC types:
      ipv4, ipv6, urls, domains, emails,
      md5, sha1, sha256, sha512, cves, registry_keys

    Args:
        file_path: Absolute path to a .pdf or .txt / .log file on the local filesystem.
    """
    if not os.path.isfile(file_path):
        return {"error": f"File not found: {file_path}"}

    try:
        if file_path.lower().endswith(".pdf"):
            with pdfplumber.open(file_path) as pdf:
                text = "\n".join(page.extract_text() or "" for page in pdf.pages)
            source_type = "pdf"
        else:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            source_type = "text"
    except Exception as e:
        return {"error": f"Failed to read file: {e}"}

    iocs = _extract_iocs(text)
    return {
        "source": file_path,
        "source_type": source_type,
        "summary": _ioc_summary(iocs),
        "iocs": iocs,
    }


# ---------------------------------------------------------------------------
# OSINT — secret-scanning patterns (48-pattern catalog from
# elementalsouls/Claude-OSINT, skills/offensive-osint/scripts/secret_scan.py)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, str, str, str]] = [
    # AWS
    ("AWS_ACCESS_KEY",      "critical", "aws",              r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS_SECRET_TYPED",    "critical", "aws",              r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key['\"\s:=]+([A-Za-z0-9/+=]{40})"),
    ("AWS_SECRET_LOOSE",    "high",     "aws",              r"(?i)aws(.{0,20})?(secret|sk)[\"'=: ]+([0-9a-z/+=]{40})"),
    # GCP
    ("GCP_SERVICE_ACCOUNT", "critical", "gcp",              r'"type"\s*:\s*"service_account"'),
    ("GOOGLE_API_KEY",      "high",     "gcp",              r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    # GitHub
    ("GH_PAT_CLASSIC",      "critical", "github",           r"\bghp_[A-Za-z0-9]{36}\b"),
    ("GH_PAT_FINEGRAINED",  "critical", "github",           r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ("GH_OAUTH",            "high",     "github",           r"\bgho_[A-Za-z0-9]{36}\b"),
    ("GH_S2S",              "high",     "github",           r"\bgh[usr]_[A-Za-z0-9]{36,}\b"),
    # Stripe
    ("STRIPE_LIVE",         "critical", "stripe",           r"\bsk_live_[0-9A-Za-z]{24,}\b"),
    ("STRIPE_TEST",         "low",      "stripe",           r"\bsk_test_[0-9A-Za-z]{24,}\b"),
    # Slack
    ("SLACK_TOKEN",         "high",     "slack",            r"\bxox[abpors]-[0-9A-Za-z\-]{10,48}\b"),
    ("SLACK_WEBHOOK",       "medium",   "slack",            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    # Email services
    ("SENDGRID",            "high",     "email_svc",        r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("MAILGUN_V1",          "high",     "email_svc",        r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("MAILGUN_LOOSE",       "high",     "email_svc",        r"\bkey-[0-9a-f]{32}\b"),
    # Twilio
    ("TWILIO_API",          "high",     "twilio",           r"\bSK[0-9a-fA-F]{32}\b"),
    ("TWILIO_SID",          "medium",   "twilio",           r"\bAC[a-f0-9]{32}\b"),
    ("TWILIO_AUTH",         "high",     "twilio",           r"(?i)twilio(.{0,20})?(auth|token)[\"'=: ]+([a-f0-9]{32})"),
    # PaaS
    ("HEROKU_API",          "medium",   "paas",             r"(?i)heroku(.{0,20})?api[\"'=: ]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    # Firebase
    ("FIREBASE_URL",        "low",      "firebase",         r"\bhttps?://[a-z0-9\-]+\.firebaseio\.com\b"),
    # Tokens / auth headers
    ("JWT",                 "medium",   "jwt",              r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("BEARER_AUTH",         "medium",   "bearer",           r"(?i)authorization[\"'=: ]+bearer\s+[A-Za-z0-9._\-]{20,}"),
    ("BASIC_AUTH_URL",      "medium",   "basic_auth",       r"https?://[^/\s:@]+:[^/\s:@]+@[^/\s]+"),
    # Private keys
    ("RSA_PRIVKEY",         "critical", "private_key",      r"-----BEGIN RSA PRIVATE KEY-----"),
    ("EC_PRIVKEY",          "critical", "private_key",      r"-----BEGIN EC PRIVATE KEY-----"),
    ("OPENSSH_PRIVKEY",     "critical", "private_key",      r"-----BEGIN OPENSSH PRIVATE KEY-----"),
    ("GENERIC_PRIVKEY",     "critical", "private_key",      r"-----BEGIN (?:DSA |PGP |)PRIVATE KEY-----"),
    # Generic
    ("GENERIC_API_KEY",     "medium",   "generic",          r"(?i)(?:api[_\-]?key|apikey|api_secret|access_token|secret[_\-]?token)['\"\s:=]+[\"']([A-Za-z0-9+/=_\-]{24,})[\"']"),
    # AI APIs
    ("ANTHROPIC_API",       "critical", "ai_api",           r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{93,}\b"),
    ("OPENAI_LEGACY",       "critical", "ai_api",           r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),
    ("OPENAI_PROJECT",      "critical", "ai_api",           r"\bsk-proj-[A-Za-z0-9_\-]{40,}T3BlbkFJ[A-Za-z0-9_\-]{40,}\b"),
    ("OPENAI_SESSION",      "high",     "ai_api",           r"\bsess-[A-Za-z0-9]{40}\b"),
    ("HUGGINGFACE",         "high",     "ai_api",           r"\bhf_[A-Za-z0-9]{30,}\b"),
    # Cloud infra
    ("CLOUDFLARE_API",      "critical", "infra_api",        r"(?i)cf[_\-]?api[_\-]?key['\"\s:=]+([a-f0-9]{37})"),
    ("DIGITALOCEAN",        "high",     "infra_api",        r"\bdop_v1_[a-f0-9]{64}\b"),
    # Package registries
    ("NPM_TOKEN",           "high",     "package_registry", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PYPI_TOKEN",          "high",     "package_registry", r"\bpypi-AgENdGV[A-Za-z0-9_\-]+\b"),
    ("DOCKER_HUB_PAT",      "high",     "package_registry", r"\bdckr_pat_[A-Za-z0-9_\-]{27,}\b"),
    # SaaS
    ("ATLASSIAN_TOKEN",     "high",     "saas_api",         r"\bATATT3xFfGF0[A-Za-z0-9_\-]{180,}\b"),
    ("LINEAR_API",          "medium",   "saas_api",         r"\blin_api_[A-Za-z0-9]{40}\b"),
    # Observability
    ("NEWRELIC_LICENSE",    "medium",   "observability",    r"\b(?:NRAA|NRAK|NRBR)-[A-F0-9]{27}\b"),
    ("DATADOG_API",         "high",     "observability",    r"(?i)dd[_\-]?api[_\-]?key['\"\s:=]+([a-f0-9]{32})"),
    ("SENTRY_DSN",          "low",      "observability",    r"https://[a-f0-9]+@o[0-9]+\.ingest\.sentry\.io/[0-9]+"),
    # Tunneling
    ("NGROK_AUTH",          "medium",   "tunneling",        r"\b[12][A-Za-z0-9]{26}_[A-Za-z0-9]{32,}\b"),
    # Bot tokens
    ("DISCORD_BOT",         "high",     "bot_token",        r"\b[MN][A-Za-z\d]{23}\.[\w\-]{6}\.[\w\-]{27}\b"),
    ("TELEGRAM_BOT",        "high",     "bot_token",        r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),
]

_SECRET_COMPILED = [
    (name, sev, cat, re.compile(pattern))
    for name, sev, cat, pattern in _SECRET_PATTERNS
]


def _run_secret_scan(text: str, source: str = "<input>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, sev, cat, rx in _SECRET_COMPILED:
            for m in rx.finditer(line):
                findings.append({
                    "pattern": name,
                    "severity": sev,
                    "category": cat,
                    "match": m.group(0)[:80],
                    "source": source,
                    "line": line_no,
                })
    return findings


# ---------------------------------------------------------------------------
# OSINT — DNS-over-HTTPS helper
# ---------------------------------------------------------------------------

_DOH_URL = "https://dns.google/resolve"


async def _dns_query(name: str, rtype: str) -> list[str]:
    """Resolve via Google DNS-over-HTTPS; return list of RDATA strings."""
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                _DOH_URL,
                params={"name": name, "type": rtype},
                headers={"Accept": "application/dns-json"},
            )
            resp.raise_for_status()
            data = resp.json()
        return [a["data"] for a in data.get("Answer", [])]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# OSINT tools
# ---------------------------------------------------------------------------

@mcp.tool()
async def whois_rdap_lookup(target: str) -> dict[str, Any]:
    """
    Perform an RDAP lookup for a domain name or IP address.
    Returns registrar, registrant, nameservers, dates, and status.

    Args:
        target: Domain (e.g. 'example.com') or IP address (e.g. '1.1.1.1').
    """
    target = target.strip().lower()
    is_ip = bool(re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', target)
                 or re.match(r'^[0-9a-f:]+$', target))
    base = "https://rdap.org"
    url = f"{base}/ip/{target}" if is_ip else f"{base}/domain/{target}"

    try:
        async with httpx.AsyncClient(
            timeout=20, follow_redirects=True,
            headers={"Accept": "application/rdap+json"},
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPStatusError as e:
        return {"error": f"RDAP HTTP {e.response.status_code} for {target}"}
    except Exception as e:
        return {"error": str(e)}

    result: dict[str, Any] = {"target": target, "type": "ip" if is_ip else "domain"}

    # Extract common fields present in both domain and IP responses
    events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
    result["registered"] = events.get("registration")
    result["last_changed"] = events.get("last changed")
    result["expiration"] = events.get("expiration")
    result["status"] = data.get("status", [])

    if not is_ip:
        # Domain-specific fields
        ns = [ns["ldhName"] for ns in data.get("nameservers", [])]
        result["nameservers"] = ns
        entities = data.get("entities", [])
        for ent in entities:
            roles = ent.get("roles", [])
            vcard = ent.get("vcardArray", [[], []])[1]
            name = next((v[3] for v in vcard if v[0] == "fn"), None)
            email = next((v[3] for v in vcard if v[0] == "email"), None)
            if "registrar" in roles:
                result["registrar"] = name
            if "registrant" in roles:
                result["registrant"] = {"name": name, "email": email}
        result["handle"] = data.get("handle")
        result["unicode_name"] = data.get("unicodeName", target)
    else:
        # IP-specific fields
        result["network_name"] = data.get("name")
        result["country"] = data.get("country")
        result["ip_version"] = data.get("ipVersion")
        result["start_address"] = data.get("startAddress")
        result["end_address"] = data.get("endAddress")
        result["cidr"] = data.get("cidr0_cidrs", [])

    return result


@mcp.tool()
async def search_certificate_transparency(domain: str, limit: int = 50) -> dict[str, Any]:
    """
    Search Certificate Transparency logs via crt.sh to discover subdomains.
    Returns unique FQDNs issued certificates for the target domain.

    Args:
        domain: Target domain, e.g. 'example.com'.
        limit: Maximum number of CT log entries to return (default 50, max 200).
    """
    domain = domain.strip().lower()
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
            resp = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
            )
            resp.raise_for_status()
            entries = resp.json()
    except Exception as e:
        return {"error": str(e)}

    limit = min(limit, 200)
    seen: set[str] = set()
    subdomains: list[str] = []
    issuers: dict[str, int] = {}

    for entry in entries:
        name_value = entry.get("name_value", "")
        issuer = entry.get("issuer_ca_id", "")
        for name in name_value.splitlines():
            name = name.strip().lstrip("*.")
            if name.endswith(f".{domain}") or name == domain:
                if name not in seen:
                    seen.add(name)
                    subdomains.append(name)
        ca = entry.get("issuer_name", "")
        if ca:
            issuers[ca] = issuers.get(ca, 0) + 1

    subdomains = sorted(subdomains)[:limit]
    return {
        "domain": domain,
        "subdomains_found": len(subdomains),
        "subdomains": subdomains,
        "top_issuers": sorted(issuers.items(), key=lambda x: -x[1])[:5],
        "total_ct_entries": len(entries),
    }


@mcp.tool()
async def search_wayback_machine(domain: str, limit: int = 30) -> dict[str, Any]:
    """
    Query the Wayback Machine CDX API for historical URLs of a domain.
    Useful for finding old endpoints, exposed files, and forgotten paths.

    Args:
        domain: Target domain, e.g. 'example.com'.
        limit: Maximum number of URLs to return (default 30, max 100).
    """
    domain = domain.strip().lower()
    limit = min(limit, 100)
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{domain}/*",
                    "output": "json",
                    "limit": limit,
                    "fl": "original,timestamp,statuscode,mimetype",
                    "collapse": "urlkey",
                    "filter": "statuscode:200",
                },
            )
            resp.raise_for_status()
            rows = resp.json()
    except Exception as e:
        return {"error": str(e)}

    if not rows:
        return {"domain": domain, "urls": [], "count": 0}

    header, *data_rows = rows
    urls = [dict(zip(header, row)) for row in data_rows]

    # Surface interesting paths
    interesting = [
        u for u in urls
        if any(kw in u["original"].lower() for kw in (
            ".env", ".git", "admin", "api", "backup", "config",
            "debug", "swagger", "graphql", "credentials", "secret",
            "token", ".sql", ".bak", ".zip", "wp-login",
        ))
    ]

    return {
        "domain": domain,
        "count": len(urls),
        "urls": urls,
        "interesting_paths": interesting,
    }


@mcp.tool()
async def check_email_security(domain: str) -> dict[str, Any]:
    """
    Audit email security posture for a domain: SPF, DMARC, and DKIM records.
    Identifies spoofing risk and SaaS provider tenancy from record values.

    Args:
        domain: Target domain, e.g. 'example.com'.
    """
    domain = domain.strip().lower()

    # Run all DNS queries concurrently
    common_dkim_selectors = ["google", "selector1", "selector2", "default", "mail", "k1", "s1", "s2", "dkim"]
    dkim_queries = [_dns_query(f"{sel}._domainkey.{domain}", "TXT") for sel in common_dkim_selectors]

    spf_records, dmarc_records, mx_records, *dkim_results = await asyncio.gather(
        _dns_query(domain, "TXT"),
        _dns_query(f"_dmarc.{domain}", "TXT"),
        _dns_query(domain, "MX"),
        *dkim_queries,
    )

    # SPF
    spf = next((r for r in spf_records if "v=spf1" in r), None)
    spf_analysis: dict[str, Any] = {"record": spf, "present": bool(spf)}
    if spf:
        spf_analysis["all_mechanism"] = (
            "-all" if "-all" in spf else
            "~all" if "~all" in spf else
            "?all" if "?all" in spf else
            "+all (UNSAFE)" if "+all" in spf else "missing"
        )
        spf_analysis["includes"] = re.findall(r'include:(\S+)', spf)
        spf_analysis["spoof_risk"] = "+all" in spf or "?all" in spf

    # DMARC
    dmarc = next((r for r in dmarc_records if "v=DMARC1" in r), None)
    dmarc_analysis: dict[str, Any] = {"record": dmarc, "present": bool(dmarc)}
    if dmarc:
        policy_match = re.search(r'\bp=(\w+)', dmarc)
        dmarc_analysis["policy"] = policy_match.group(1) if policy_match else "none"
        sp_match = re.search(r'\bsp=(\w+)', dmarc)
        dmarc_analysis["subdomain_policy"] = sp_match.group(1) if sp_match else dmarc_analysis["policy"]
        rua_match = re.search(r'\brua=([^;]+)', dmarc)
        dmarc_analysis["aggregate_reports"] = rua_match.group(1).strip() if rua_match else None
        dmarc_analysis["spoof_risk"] = dmarc_analysis["policy"] == "none"

    # DKIM
    dkim_found: dict[str, str] = {}
    for selector, results in zip(common_dkim_selectors, dkim_results):
        if results:
            dkim_found[selector] = " ".join(results)

    # MX
    mx_hosts = sorted(mx_records)

    # Spoof feasibility score
    risks = []
    if not spf:
        risks.append("No SPF record")
    elif "+all" in (spf or ""):
        risks.append("SPF uses +all (permits any sender)")
    if not dmarc:
        risks.append("No DMARC record")
    elif dmarc_analysis.get("policy") == "none":
        risks.append("DMARC policy=none (monitor only, no enforcement)")
    if not dkim_found:
        risks.append("No DKIM records found for common selectors")

    spoof_risk_level = "HIGH" if len(risks) >= 3 else "MEDIUM" if risks else "LOW"

    return {
        "domain": domain,
        "spf": spf_analysis,
        "dmarc": dmarc_analysis,
        "dkim": {"selectors_found": dkim_found, "present": bool(dkim_found)},
        "mx": mx_hosts,
        "spoof_risk": {"level": spoof_risk_level, "reasons": risks},
    }


@mcp.tool()
async def probe_microsoft_tenant(domain: str) -> dict[str, Any]:
    """
    Probe Microsoft/Azure Entra ID (formerly Azure AD) for tenant information.
    Reveals tenant GUID, federation type, IdP metadata, and M365 tenancy.
    No authentication required — uses public discovery endpoints.

    Args:
        domain: Target domain, e.g. 'example.com'.
    """
    domain = domain.strip().lower()
    results: dict[str, Any] = {"domain": domain}

    async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
        # getuserrealm — reveals namespace type and federation metadata
        try:
            resp = await client.get(
                "https://login.microsoftonline.com/getuserrealm.srf",
                params={"login": f"user@{domain}", "json": "1"},
            )
            realm = resp.json()
            results["namespace_type"] = realm.get("NameSpaceType")  # Managed / Federated / Unknown
            results["federation_brand"] = realm.get("FederationBrandName")
            results["auth_url"] = realm.get("AuthURL")
            results["cloud_instance"] = realm.get("CloudInstanceName")
            results["domain_name"] = realm.get("DomainName")
        except Exception as e:
            results["getuserrealm_error"] = str(e)

        # OpenID configuration — reveals tenant GUID
        try:
            resp = await client.get(
                f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration"
            )
            oidc = resp.json()
            issuer = oidc.get("issuer", "")
            tenant_id_match = re.search(
                r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                issuer,
            )
            results["tenant_id"] = tenant_id_match.group(0) if tenant_id_match else None
            results["token_endpoint"] = oidc.get("token_endpoint")
            results["m365_tenant"] = bool(tenant_id_match)
        except Exception as e:
            results["oidc_error"] = str(e)

        # Check for ADFS
        try:
            resp = await client.get(
                f"https://adfs.{domain}/adfs/ls/IdpInitiatedSignOn.aspx",
                timeout=5,
            )
            results["adfs_detected"] = resp.status_code == 200
        except Exception:
            results["adfs_detected"] = False

        # SharePoint tenant check
        sp_domain = domain.replace(".", "-")
        try:
            resp = await client.get(
                f"https://{sp_domain}.sharepoint.com/_api/web",
                timeout=5,
            )
            results["sharepoint_tenant"] = resp.status_code in (200, 401, 403)
        except Exception:
            results["sharepoint_tenant"] = False

    return results


@mcp.tool()
async def scan_text_for_secrets(
    text: str,
    source: str = "<input>",
) -> dict[str, Any]:
    """
    Scan text for hardcoded secrets using the 48-pattern catalog from the
    elementalsouls/Claude-OSINT offensive-osint skill.

    Covers: AWS, GCP, GitHub, Stripe, Slack, SendGrid, Twilio, Heroku,
    JWT, private keys, Anthropic/OpenAI/HuggingFace AI API keys,
    Cloudflare, DigitalOcean, npm/PyPI/Docker tokens, Datadog,
    Discord, Telegram bot tokens, and more.

    Args:
        text: Text content to scan (source code, config files, logs, etc.).
        source: Label for the source (shown in findings), e.g. a filename.
    """
    findings = _run_secret_scan(text, source)
    severity_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    return {
        "source": source,
        "total_findings": len(findings),
        "severity_summary": severity_counts,
        "findings": findings,
    }


@mcp.tool()
async def scan_url_for_secrets(url: str) -> dict[str, Any]:
    """
    Fetch a URL (webpage, JavaScript file, config endpoint, or PDF) and scan
    the content for hardcoded secrets using the 48-pattern catalog.

    Args:
        url: URL to fetch and scan.
    """
    try:
        text, source_type = await _fetch_text_from_url(url)
    except httpx.HTTPStatusError as e:
        return {"error": f"HTTP {e.response.status_code} fetching {url}"}
    except Exception as e:
        return {"error": str(e)}

    findings = _run_secret_scan(text, source=url)
    severity_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    return {
        "source": url,
        "source_type": source_type,
        "total_findings": len(findings),
        "severity_summary": severity_counts,
        "findings": findings,
    }


@mcp.tool()
async def search_shodan(query: str, limit: int = 10) -> dict[str, Any]:
    """
    Search Shodan for internet-facing hosts matching a query.
    Requires SHODAN_API_KEY environment variable.

    Example queries: 'hostname:example.com', 'ssl.cert.subject.cn:example.com',
    'org:"Acme Corp" port:443', 'product:nginx country:US'.

    Args:
        query: Shodan search query string.
        limit: Maximum number of results (default 10, max 100).
    """
    if not SHODAN_API_KEY:
        return {"error": "SHODAN_API_KEY environment variable is not set"}

    limit = min(limit, 100)
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                "https://api.shodan.io/shodan/host/search",
                params={"query": query, "key": SHODAN_API_KEY, "limit": limit},
            )
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPStatusError as e:
        return {"error": f"Shodan API HTTP {e.response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

    matches = data.get("matches", [])
    results = []
    for m in matches:
        results.append({
            "ip": m.get("ip_str"),
            "port": m.get("port"),
            "transport": m.get("transport"),
            "org": m.get("org"),
            "isp": m.get("isp"),
            "country": m.get("location", {}).get("country_name"),
            "city": m.get("location", {}).get("city"),
            "hostnames": m.get("hostnames", []),
            "domains": m.get("domains", []),
            "os": m.get("os"),
            "product": m.get("product"),
            "version": m.get("version"),
            "cves": list(m.get("vulns", {}).keys()),
            "banner": (m.get("data") or "")[:300],
            "timestamp": m.get("timestamp"),
        })

    return {
        "query": query,
        "total": data.get("total", 0),
        "returned": len(results),
        "results": results,
    }


@mcp.tool()
async def generate_osint_dorks(target: str) -> dict[str, Any]:
    """
    Generate Google and Shodan dork query strings for a target domain.
    Based on the 80+ dork templates from the elementalsouls/Claude-OSINT skill.
    Returns ready-to-use query strings — no API calls are made.

    Args:
        target: Target domain or organisation name, e.g. 'example.com'.
    """
    d = target.strip().lower()
    # Bare org name for Google queries that don't use site:
    org = d.split(".")[0]

    google_dorks = {
        "exposed_files": [
            f'site:{d} filetype:env',
            f'site:{d} filetype:sql',
            f'site:{d} filetype:bak',
            f'site:{d} filetype:log',
            f'site:{d} filetype:conf',
            f'site:{d} filetype:yaml',
            f'site:{d} filetype:json inurl:config',
        ],
        "exposed_directories": [
            f'site:{d} intitle:"index of"',
            f'site:{d} intitle:"index of /" intext:".git"',
            f'site:{d} inurl:".git" intitle:"index of"',
            f'site:{d} intitle:"directory listing"',
        ],
        "admin_panels": [
            f'site:{d} inurl:admin',
            f'site:{d} inurl:login',
            f'site:{d} inurl:dashboard',
            f'site:{d} intitle:"admin panel"',
            f'site:{d} inurl:wp-admin',
            f'site:{d} inurl:phpmyadmin',
        ],
        "api_endpoints": [
            f'site:{d} inurl:api',
            f'site:{d} inurl:swagger',
            f'site:{d} inurl:graphql',
            f'site:{d} inurl:openapi',
            f'site:{d} inurl:v1 OR inurl:v2 OR inurl:v3',
        ],
        "cloud_storage": [
            f'site:s3.amazonaws.com "{org}"',
            f'site:blob.core.windows.net "{org}"',
            f'site:storage.googleapis.com "{org}"',
            f'"{d}" site:pastebin.com',
            f'"{d}" site:github.com',
        ],
        "credentials_leaks": [
            f'"{d}" password filetype:xls OR filetype:xlsx OR filetype:csv',
            f'site:github.com "{d}" password',
            f'site:github.com "{d}" secret',
            f'site:github.com "{d}" api_key',
            f'site:trello.com "{org}"',
        ],
        "subdomains_and_infra": [
            f'site:*.{d}',
            f'site:{d} -www',
            f'"{d}" inurl:vpn OR inurl:remote OR inurl:citrix',
        ],
    }

    shodan_dorks = {
        "general": [
            f'hostname:{d}',
            f'ssl.cert.subject.cn:{d}',
            f'ssl.cert.subject.cn:*.{d}',
            f'http.host:{d}',
        ],
        "cloud_and_infra": [
            f'org:"{org}" port:22',
            f'org:"{org}" port:3389',
            f'org:"{org}" port:445',
            f'org:"{org}" port:5432',
            f'org:"{org}" port:27017',
            f'org:"{org}" product:kubernetes',
            f'org:"{org}" product:jenkins',
        ],
        "exposed_services": [
            f'hostname:{d} port:9200',    # Elasticsearch
            f'hostname:{d} port:6379',    # Redis
            f'hostname:{d} port:5601',    # Kibana
            f'hostname:{d} port:8500',    # Consul
            f'hostname:{d} port:2375',    # Docker API
            f'hostname:{d} product:nginx',
            f'hostname:{d} http.title:"403 Forbidden"',
        ],
        "vulnerabilities": [
            f'hostname:{d} vuln:CVE-2021-44228',   # Log4Shell
            f'hostname:{d} vuln:CVE-2021-26855',   # ProxyLogon
            f'hostname:{d} http.component:struts',
        ],
    }

    high_value_ports = [
        {"port": 21,    "service": "FTP",         "risk": "HIGH"},
        {"port": 22,    "service": "SSH",         "risk": "MEDIUM"},
        {"port": 23,    "service": "Telnet",      "risk": "CRITICAL"},
        {"port": 25,    "service": "SMTP",        "risk": "MEDIUM"},
        {"port": 80,    "service": "HTTP",        "risk": "LOW"},
        {"port": 443,   "service": "HTTPS",       "risk": "LOW"},
        {"port": 445,   "service": "SMB",         "risk": "CRITICAL"},
        {"port": 1433,  "service": "MSSQL",       "risk": "CRITICAL"},
        {"port": 3306,  "service": "MySQL",       "risk": "CRITICAL"},
        {"port": 3389,  "service": "RDP",         "risk": "CRITICAL"},
        {"port": 5432,  "service": "PostgreSQL",  "risk": "CRITICAL"},
        {"port": 6379,  "service": "Redis",       "risk": "CRITICAL"},
        {"port": 8080,  "service": "HTTP-Alt",    "risk": "MEDIUM"},
        {"port": 8443,  "service": "HTTPS-Alt",   "risk": "MEDIUM"},
        {"port": 9200,  "service": "Elasticsearch","risk": "CRITICAL"},
        {"port": 27017, "service": "MongoDB",     "risk": "CRITICAL"},
    ]

    # Common API/GraphQL probe paths from the repo's 28+13 path lists
    api_probe_paths = [
        "/api/", "/api/v1/", "/api/v2/", "/api/v3/",
        "/swagger.json", "/swagger/index.html", "/swagger-ui.html",
        "/openapi.json", "/openapi.yaml", "/api-docs",
        "/v1/api-docs", "/v2/api-docs",
        "/graphql", "/graphiql", "/graphql/playground",
        "/.well-known/openid-configuration",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
        "/.env", "/.git/HEAD", "/config.json", "/settings.json",
        "/robots.txt", "/sitemap.xml",
    ]

    return {
        "target": d,
        "google_dorks": google_dorks,
        "shodan_dorks": shodan_dorks,
        "high_value_ports": high_value_ports,
        "api_probe_paths": api_probe_paths,
    }


@mcp.tool()
async def osint_domain_recon(domain: str) -> dict[str, Any]:
    """
    Run a comprehensive OSINT reconnaissance pass on a domain.
    Concurrently executes: RDAP/WHOIS, Certificate Transparency subdomain
    discovery, Wayback Machine historical URLs, email security audit
    (SPF/DMARC/DKIM), and Microsoft tenant probing.

    Returns a unified report with all findings plus an executive summary.
    Only use against domains you own or have explicit written authorisation to test.

    Args:
        domain: Target domain, e.g. 'example.com'.
    """
    domain = domain.strip().lower()

    rdap, ct, wayback, email_sec, ms_tenant = await asyncio.gather(
        whois_rdap_lookup(domain),
        search_certificate_transparency(domain, limit=50),
        search_wayback_machine(domain, limit=30),
        check_email_security(domain),
        probe_microsoft_tenant(domain),
    )

    # Executive summary
    subdomain_count = ct.get("subdomains_found", 0)
    interesting_paths = wayback.get("interesting_paths", [])
    spoof_risk = email_sec.get("spoof_risk", {})
    m365 = ms_tenant.get("m365_tenant", False)
    ns_type = ms_tenant.get("namespace_type", "Unknown")

    findings: list[str] = []
    if subdomain_count:
        findings.append(f"{subdomain_count} subdomains found via CT logs")
    if interesting_paths:
        findings.append(f"{len(interesting_paths)} interesting historical paths in Wayback Machine")
    if spoof_risk.get("level") in ("HIGH", "MEDIUM"):
        findings.append(f"Email spoofing risk: {spoof_risk['level']} — {'; '.join(spoof_risk.get('reasons', []))}")
    if m365:
        findings.append(f"Microsoft 365 tenant confirmed ({ns_type}); tenant ID: {ms_tenant.get('tenant_id')}")
    if rdap.get("registrar"):
        findings.append(f"Registrar: {rdap['registrar']}, expires: {rdap.get('expiration', 'unknown')}")

    return {
        "domain": domain,
        "summary": findings,
        "rdap": rdap,
        "certificate_transparency": ct,
        "wayback_machine": wayback,
        "email_security": email_sec,
        "microsoft_tenant": ms_tenant,
    }


# ---------------------------------------------------------------------------
# WorldMonitor — proxy client
# koala73/worldmonitor (AGPL-3.0)
# Requires: WORLDMONITOR_API_KEY in .env
# ---------------------------------------------------------------------------

_WM_MCP_URL = "https://worldmonitor.app/api/mcp"
_WM_COUNTER = 0


async def _wm_call(tool_name: str, arguments: dict[str, Any], timeout: float = 30) -> Any:
    """Call a WorldMonitor MCP tool via JSON-RPC 2.0 and unwrap the result."""
    global _WM_COUNTER
    if not WORLDMONITOR_API_KEY:
        return {"error": "WORLDMONITOR_API_KEY is not set — get a key at worldmonitor.app"}

    _WM_COUNTER += 1
    payload = {
        "jsonrpc": "2.0",
        "id": _WM_COUNTER,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                _WM_MCP_URL,
                json=payload,
                headers={
                    "Authorization": f"Bearer {WORLDMONITOR_API_KEY}",
                    "Content-Type": "application/json",
                },
            )
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPStatusError as e:
        return {"error": f"WorldMonitor API HTTP {e.response.status_code}"}
    except httpx.TimeoutException:
        return {"error": f"WorldMonitor API timed out after {timeout}s"}
    except Exception as e:
        return {"error": str(e)}

    if "error" in data:
        err = data["error"]
        return {"error": err.get("message", str(err)) if isinstance(err, dict) else str(err)}

    content = data.get("result", {}).get("content", [])
    if not content:
        return {"error": "Empty response from WorldMonitor"}

    text = content[0].get("text", "") if content else ""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return {"text": text}


# ---------------------------------------------------------------------------
# WorldMonitor — cache-read tools (near-real-time, millisecond latency)
# ---------------------------------------------------------------------------

@mcp.tool()
async def wm_get_market_data(focus: str = "all") -> Any:
    """
    Fetch live global market data from WorldMonitor.
    Covers equities (92 exchanges), crypto, and commodities.
    Sourced from Finnhub, Yahoo Finance, and CoinGecko via Upstash Redis cache.

    Args:
        focus: 'stocks' | 'crypto' | 'commodities' | 'all'
    """
    return await _wm_call("get_market_data", {"focus": focus})


@mcp.tool()
async def wm_get_conflict_events(region: str = "", limit: int = 20) -> Any:
    """
    Fetch armed conflict events from WorldMonitor.
    Sourced from UCDP and ACLED databases.

    Args:
        region: Optional region filter (e.g. 'Middle East', 'Ukraine', 'Africa').
        limit:  Maximum events to return (default 20).
    """
    args: dict[str, Any] = {"limit": limit}
    if region:
        args["region"] = region
    return await _wm_call("get_conflict_events", args)


@mcp.tool()
async def wm_get_aviation_data(focus: str = "all") -> Any:
    """
    Fetch live aviation intelligence from WorldMonitor.
    Covers ADS-B flight tracking, NOTAM airspace closures, and anomaly alerts.
    Sourced from OpenSky, AviationStack, ICAO, and Wingbits.

    Args:
        focus: 'tracking' | 'alerts' | 'notams' | 'all'
    """
    return await _wm_call("get_aviation_data", {"focus": focus})


@mcp.tool()
async def wm_get_climate_data(focus: str = "all") -> Any:
    """
    Fetch climate intelligence from WorldMonitor.
    Covers temperature anomalies, natural disasters, CO2 levels, ocean temps, and sea ice.
    Sourced from ReliefWeb, NOAA, and satellite data.

    Args:
        focus: 'anomalies' | 'disasters' | 'co2' | 'ocean' | 'ice' | 'all'
    """
    return await _wm_call("get_climate_data", {"focus": focus})


@mcp.tool()
async def wm_get_cyber_threats(focus: str = "all") -> Any:
    """
    Fetch cyber threat intelligence from WorldMonitor.
    Covers active threat actors, advisories, DDoS anomalies, and vulnerability exploits.
    Sourced from Cloudflare Radar and curated threat feeds.

    Args:
        focus: 'threats' | 'advisories' | 'ddos' | 'all'
    """
    return await _wm_call("get_cyber_threats", {"focus": focus})


@mcp.tool()
async def wm_get_economic_data(focus: str = "all", region: str = "") -> Any:
    """
    Fetch macroeconomic intelligence from WorldMonitor.
    Covers IMF WEO projections, FRED rates, Eurostat, BIS banking stats, trade flows,
    consumer prices, and food security indices.

    Args:
        focus:  'macro' | 'trade' | 'financial' | 'consumer' | 'all'
        region: Optional region filter (e.g. 'EU', 'US', 'Asia').
    """
    args: dict[str, Any] = {"focus": focus}
    if region:
        args["region"] = region
    return await _wm_call("get_economic_data", args)


@mcp.tool()
async def wm_get_natural_events(event_type: str = "all", limit: int = 20) -> Any:
    """
    Fetch natural disaster and hazard events from WorldMonitor.
    Covers earthquakes, wildfires, floods, and volcanic activity.

    Args:
        event_type: 'earthquake' | 'wildfire' | 'flood' | 'volcanic' | 'all'
        limit:      Maximum events to return.
    """
    return await _wm_call("get_natural_events", {"type": event_type, "limit": limit})


@mcp.tool()
async def wm_get_sanctions_data(focus: str = "all") -> Any:
    """
    Fetch sanctions intelligence from WorldMonitor.
    Covers sanctioned entities, pressure indices, and regime analysis.

    Args:
        focus: 'pressure' | 'entities' | 'all'
    """
    return await _wm_call("get_sanctions_data", {"focus": focus})


@mcp.tool()
async def wm_get_supply_chain_data(focus: str = "all") -> Any:
    """
    Fetch global supply chain intelligence from WorldMonitor.
    Covers maritime chokepoints (Suez, Hormuz, Malacca), port activity, and shipping stress.
    Sourced from AISStream, PortWatch, and Corridor Risk.

    Args:
        focus: 'chokepoints' | 'shipping' | 'portwatch' | 'all'
    """
    return await _wm_call("get_supply_chain_data", {"focus": focus})


@mcp.tool()
async def wm_get_military_data(focus: str = "all") -> Any:
    """
    Fetch military intelligence from WorldMonitor.
    Covers tracked military flights, theater posture assessments, and USNI fleet positioning.
    Sourced from ADS-B data and open-source military tracking.

    Args:
        focus: 'flights' | 'posture' | 'fleet' | 'all'
    """
    return await _wm_call("get_military_data", {"focus": focus})


@mcp.tool()
async def wm_get_seismology_data(min_magnitude: float = 4.0, limit: int = 20) -> Any:
    """
    Fetch seismology data from WorldMonitor.
    Recent earthquake events with location, depth, and magnitude.

    Args:
        min_magnitude: Minimum Richter magnitude to include (default 4.0).
        limit:         Maximum events to return (default 20).
    """
    return await _wm_call("get_seismology_data", {"min_magnitude": min_magnitude, "limit": limit})


@mcp.tool()
async def wm_get_wildfire_data(region: str = "", limit: int = 20) -> Any:
    """
    Fetch active wildfire detections from WorldMonitor.
    Sourced from NASA FIRMS satellite thermal anomaly data.

    Args:
        region: Optional region filter (e.g. 'North America', 'Europe', 'Australia').
        limit:  Maximum fire detections to return.
    """
    args: dict[str, Any] = {"limit": limit}
    if region:
        args["region"] = region
    return await _wm_call("get_wildfire_data", args)


@mcp.tool()
async def wm_get_radiation_data(region: str = "") -> Any:
    """
    Fetch radiation monitoring data from WorldMonitor.
    Environmental radiation observations from global sensor networks.

    Args:
        region: Optional region filter.
    """
    args: dict[str, Any] = {}
    if region:
        args["region"] = region
    return await _wm_call("get_radiation_data", args)


@mcp.tool()
async def wm_get_displacement_data(region: str = "") -> Any:
    """
    Fetch population displacement and refugee data from WorldMonitor.
    Sourced from UNHCR displacement summaries.

    Args:
        region: Optional region filter.
    """
    args: dict[str, Any] = {}
    if region:
        args["region"] = region
    return await _wm_call("get_displacement_data", args)


@mcp.tool()
async def wm_get_prediction_markets(focus: str = "all") -> Any:
    """
    Fetch prediction market odds from WorldMonitor.
    Sourced from Polymarket covering geopolitical, economic, and conflict events.

    Args:
        focus: 'political' | 'economic' | 'conflict' | 'all'
    """
    return await _wm_call("get_prediction_markets", {"focus": focus})


@mcp.tool()
async def wm_get_unrest_events(region: str = "", limit: int = 20) -> Any:
    """
    Fetch civil unrest and protest events from WorldMonitor.
    Covers protests, riots, strikes, and government crackdowns.

    Args:
        region: Optional region filter.
        limit:  Maximum events to return.
    """
    args: dict[str, Any] = {"limit": limit}
    if region:
        args["region"] = region
    return await _wm_call("get_unrest_events", args)


@mcp.tool()
async def wm_get_gpsjam_data() -> Any:
    """
    Fetch GPS interference (jamming/spoofing) data from WorldMonitor.
    Sourced from Wingbits ADS-B network correlation analysis.
    Shows active jamming zones with geographic coverage.
    """
    return await _wm_call("get_gpsjam_data", {})


@mcp.tool()
async def wm_get_weather_alerts(region: str = "") -> Any:
    """
    Fetch active severe weather alerts from WorldMonitor.
    Covers storms, floods, heat events, and other extreme weather.

    Args:
        region: Optional region filter.
    """
    args: dict[str, Any] = {}
    if region:
        args["region"] = region
    return await _wm_call("get_weather_alerts", args)


@mcp.tool()
async def wm_get_energy_data(focus: str = "all") -> Any:
    """
    Fetch energy intelligence from WorldMonitor.
    Covers crude oil inventories, natural gas, SPR levels, and energy infrastructure.
    Sourced from EIA (US Energy Information Administration).

    Args:
        focus: 'prices' | 'infrastructure' | 'storage' | 'all'
    """
    return await _wm_call("get_energy_data", {"focus": focus})


@mcp.tool()
async def wm_get_health_data(focus: str = "all") -> Any:
    """
    Fetch global health intelligence from WorldMonitor.
    Covers disease outbreaks, vaccine-preventable disease (VPD) tracker,
    and epidemic risk indicators.

    Args:
        focus: 'outbreaks' | 'vpd' | 'risk' | 'all'
    """
    return await _wm_call("get_health_data", {"focus": focus})


# ---------------------------------------------------------------------------
# WorldMonitor — AI/RPC tools (LLM-synthesised, up to 30s)
# ---------------------------------------------------------------------------

@mcp.tool()
async def wm_get_world_brief(focus: str = "") -> Any:
    """
    Fetch an AI-synthesised global intelligence brief from WorldMonitor.
    Assembles context from all data domains and produces an executive summary
    of the most significant current world events and risk signals.
    Response time up to 30 seconds.

    Args:
        focus: Optional comma-separated domain focus
               (e.g. 'conflict,market,cyber'). Empty = all domains.
    """
    args: dict[str, Any] = {}
    if focus:
        args["focus"] = focus
    return await _wm_call("get_world_brief", args, timeout=35)


@mcp.tool()
async def wm_get_country_brief(country: str, focus: str = "") -> Any:
    """
    Fetch an AI-synthesised per-country intelligence brief from WorldMonitor.
    Covers political stability, economic indicators, conflict activity,
    sanctions exposure, and displacement data for a single country.
    Response time up to 30 seconds.

    Args:
        country: Country name or ISO code, e.g. 'Iran', 'UA', 'China'.
        focus:   Optional domain focus (e.g. 'economic,military').
    """
    args: dict[str, Any] = {"country": country}
    if focus:
        args["focus"] = focus
    return await _wm_call("get_country_brief", args, timeout=35)


@mcp.tool()
async def wm_analyze_situation(
    query: str,
    domain_focus: str = "",
    geo_context: str = "",
) -> Any:
    """
    Run a cross-domain situation analysis using WorldMonitor's AI analyst.
    The analyst assembles relevant real-time data across all intelligence
    domains and produces a structured analytical assessment.
    Response time up to 30 seconds.

    Args:
        query:        The analytical question or scenario, e.g.
                      'What is the current threat posture in the Red Sea?'
        domain_focus: Optional comma-separated domains to prioritise
                      (e.g. 'maritime,military,sanctions').
        geo_context:  Optional geographic scope (e.g. 'Middle East', 'Taiwan Strait').
    """
    args: dict[str, Any] = {"query": query}
    if domain_focus:
        args["domain_focus"] = domain_focus
    if geo_context:
        args["geo_context"] = geo_context
    return await _wm_call("analyze_situation", args, timeout=35)


@mcp.tool()
async def wm_generate_forecasts(
    topic: str,
    timeframe: str = "90d",
    domains: str = "",
) -> Any:
    """
    Generate AI-powered geopolitical and economic forecasts using WorldMonitor.
    Produces probabilistic scenario forecasts grounded in real-time intelligence.
    Response time up to 30 seconds.

    Args:
        topic:     Forecast topic, e.g. 'Iran nuclear negotiations',
                   'Taiwan Strait military escalation', 'EUR/USD trajectory'.
        timeframe: Forecast horizon — '30d', '90d', '180d', '1y' (default '90d').
        domains:   Optional comma-separated domain focus
                   (e.g. 'conflict,economic,sanctions').
    """
    args: dict[str, Any] = {"topic": topic, "timeframe": timeframe}
    if domains:
        args["domains"] = domains
    return await _wm_call("generate_forecasts", args, timeout=35)


# ---------------------------------------------------------------------------
# Server info resource
# ---------------------------------------------------------------------------

@mcp.resource("info://server")
def server_info() -> str:
    """Return server capabilities."""
    nvd_status = "configured" if NVD_API_KEY else "not set (rate-limited to 5 req/30s)"
    vc_status  = "configured" if VULNCHECK_API_KEY else "not set (VulnCheck tools unavailable)"
    sh_status  = "configured" if SHODAN_API_KEY else "not set"
    wm_status  = "configured" if WORLDMONITOR_API_KEY else "not set (WorldMonitor tools unavailable)"
    return (
        "Security Intelligence MCP Server\n"
        f"  NVD_API_KEY:           {nvd_status}\n"
        f"  VULNCHECK_API_KEY:     {vc_status}\n"
        f"  SHODAN_API_KEY:        {sh_status}\n"
        f"  WORLDMONITOR_API_KEY:  {wm_status}\n"
        "\n"
        "CVE tools:         get_cve, get_cve_nist, get_cve_vulncheck, search_cves_nist\n"
        "ATT&CK tools:      get_attack_technique, search_attack_techniques, "
        "get_attack_tactic, get_cve_with_ttps\n"
        "Graph tools:       build_attack_graph, build_multi_cve_graph\n"
        "IOC tools:         extract_iocs_from_url, extract_iocs_from_file\n"
        "OSINT tools:       osint_domain_recon, whois_rdap_lookup, "
        "search_certificate_transparency, search_wayback_machine, "
        "check_email_security, probe_microsoft_tenant, "
        "scan_text_for_secrets, scan_url_for_secrets, "
        "generate_osint_dorks, search_shodan\n"
        "WorldMonitor tools (cache): wm_get_market_data, wm_get_conflict_events, "
        "wm_get_aviation_data, wm_get_climate_data, wm_get_cyber_threats, "
        "wm_get_economic_data, wm_get_natural_events, wm_get_sanctions_data, "
        "wm_get_supply_chain_data, wm_get_military_data, wm_get_seismology_data, "
        "wm_get_wildfire_data, wm_get_radiation_data, wm_get_displacement_data, "
        "wm_get_prediction_markets, wm_get_unrest_events, wm_get_gpsjam_data, "
        "wm_get_weather_alerts, wm_get_energy_data, wm_get_health_data\n"
        "WorldMonitor tools (AI):    wm_get_world_brief, wm_get_country_brief, "
        "wm_analyze_situation, wm_generate_forecasts"
    )


if __name__ == "__main__":
    mcp.run()
