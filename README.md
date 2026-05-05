# CVE MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that fetches CVE information from **NIST NVD** and **VulnCheck**.

## Tools

| Tool | Description |
|------|-------------|
| `get_cve(cve_id)` | Fetch from both NIST and VulnCheck and merge results |
| `get_cve_nist(cve_id)` | Fetch CVE details from NIST NVD |
| `search_cves_nist(keyword, results_per_page, severity)` | Search CVEs in NIST NVD by keyword |
| `get_cve_vulncheck(cve_id)` | Fetch enrichment data from VulnCheck (exploits, KEV, EPSS) |

## Resources

| URI | Description |
|-----|-------------|
| `info://server` | Server status and API key configuration |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `NVD_API_KEY` | Optional | NIST NVD API key — raises rate limit from 5 to 50 req/30s. Get one at https://nvd.nist.gov/developers/request-an-api-key |
| `VULNCHECK_API_KEY` | Required for VulnCheck tools | VulnCheck API token. Get one at https://vulncheck.com |

## Installation

```bash
pip install -e .
```

## Running

```bash
# With API keys
NVD_API_KEY=your-key VULNCHECK_API_KEY=your-token python server.py

# Without API keys (NIST only, rate-limited)
python server.py
```

Or with the MCP CLI:

```bash
mcp run server.py
```

## Connecting to Claude Desktop

Add this to your `claude_desktop_config.json`:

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
get_cve("CVE-2021-44228")          # Log4Shell — full merged result
get_cve_nist("CVE-2024-3400")      # PAN-OS command injection
search_cves_nist("openssh", severity="CRITICAL")
get_cve_vulncheck("CVE-2023-44487") # HTTP/2 Rapid Reset — exploit + KEV data
```
