# CVE MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that fetches CVE information from **NIST NVD** and **VulnCheck**, and enriches results with **MITRE ATT&CK** TTPs.

## Tools

### CVE tools

| Tool | Description |
|------|-------------|
| `get_cve(cve_id)` | Fetch from both NIST NVD and VulnCheck and merge results |
| `get_cve_nist(cve_id)` | Fetch CVE details from NIST NVD (CVSS, severity, weaknesses) |
| `search_cves_nist(keyword, results_per_page, severity)` | Search CVEs in NIST NVD by keyword |
| `get_cve_vulncheck(cve_id)` | Fetch enrichment data from VulnCheck (exploits, KEV, EPSS) |

### MITRE ATT&CK tools

| Tool | Description |
|------|-------------|
| `get_attack_technique(technique_id)` | Fetch a technique by ID, e.g. `T1190`, `T1059.001` |
| `search_attack_techniques(keyword, tactic, limit)` | Search techniques by name/description keyword |
| `get_attack_tactic(tactic)` | List all techniques for a tactic, e.g. `initial-access` |
| `get_cve_with_ttps(cve_id)` | Full CVE details + matched ATT&CK techniques |

## Resources

| URI | Description |
|-----|-------------|
| `info://server` | Server status and configured API keys |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `NVD_API_KEY` | Optional | NIST NVD API key — raises rate limit from 5 to 50 req/30s |
| `VULNCHECK_API_KEY` | Required for VulnCheck tools | VulnCheck API token |

## Installation

```bash
pip install -e .
```

## Running

```bash
python server.py
```

Or with the MCP CLI:

```bash
mcp run server.py
```

## Connecting to Claude Desktop

```json
{
  "mcpServers": {
    "cve": {
      "command": "python",
      "args": ["/path/to/server.py"],
      "env": {
        "NVD_API_KEY": "your-nvd-api-key",
        "VULNCHECK_API_KEY": "your-vulncheck-token"
      }
    }
  }
}
```

## Example Usage

```
get_cve("CVE-2021-44228")                          # Log4Shell — NVD + VulnCheck
get_cve_with_ttps("CVE-2021-44228")                # Log4Shell + matched ATT&CK techniques
get_attack_technique("T1190")                       # Exploit Public-Facing Application
get_attack_technique("T1059.001")                   # PowerShell sub-technique
search_attack_techniques("phishing", tactic="initial-access")
get_attack_tactic("lateral-movement")               # All lateral movement techniques
search_cves_nist("openssh", severity="CRITICAL")
```
