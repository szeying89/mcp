# CVE MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that fetches CVE information from **NIST NVD** and **VulnCheck**, enriches results with **MITRE ATT&CK** TTPs, generates **attack graph visualizations**, **extracts IOCs** from webpages and PDF reports, and performs **OSINT domain reconnaissance**.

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

### Attack graph tools

| Tool | Description |
|------|-------------|
| `build_attack_graph(cve_id)` | Build and visualize the attack graph for a single CVE |
| `build_multi_cve_graph(cve_ids)` | Build a combined graph for multiple CVEs showing shared TTPs |

Both graph tools return:
- **`nodes` / `edges`** — structured JSON for custom renderers (D3.js, Cytoscape.js, etc.)
- **`mermaid`** — Mermaid diagram source, paste into [mermaid.live](https://mermaid.live) or any Mermaid-aware renderer
- **`dot`** — Graphviz DOT source, render with `dot -Tsvg graph.dot > graph.svg`

### Graph node colours

| Node type | Colour | Meaning |
|-----------|--------|---------|
| CVE | Red | The vulnerability |
| Technique | Blue | ATT&CK technique matched from CVE description |
| Sub-technique | Light blue | ATT&CK sub-technique |
| Tactic | Green | ATT&CK tactic phase |
| Weakness | Purple | CWE weakness from NVD |

### IOC extraction tools

| Tool | Description |
|------|-------------|
| `extract_iocs_from_url(url)` | Fetch a URL (webpage or PDF) and extract all IOCs |
| `extract_iocs_from_file(file_path)` | Extract IOCs from a local PDF or text file |

Both tools:
- Auto-detect PDF vs HTML (via `Content-Type` header or file extension)
- Refang defanged indicators (`hxxp`, `[.]`, `(.)` notation common in threat reports)
- Filter private/loopback IPs and version-number false positives
- Return a `summary` (counts per type) and full `iocs` dict

**Extracted IOC types:** `ipv4`, `ipv6`, `urls`, `domains`, `emails`, `md5`, `sha1`, `sha256`, `sha512`, `cves`, `registry_keys`

### OSINT tools

Capabilities ported from [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) (MIT).

| Tool | Description |
|------|-------------|
| `osint_domain_recon(domain)` | All-in-one recon: RDAP + CT logs + Wayback + email security + MS tenant (concurrent) |
| `whois_rdap_lookup(target)` | RDAP lookup for a domain or IP — registrar, nameservers, dates, CIDR |
| `search_certificate_transparency(domain, limit)` | crt.sh CT log subdomain discovery |
| `search_wayback_machine(domain, limit)` | Wayback Machine CDX API — historical URLs and interesting paths |
| `check_email_security(domain)` | SPF / DMARC / DKIM audit with spoofing risk scoring |
| `probe_microsoft_tenant(domain)` | Azure/Entra tenant GUID, namespace type, federation, ADFS, SharePoint |
| `scan_text_for_secrets(text, source)` | 48-pattern secret scanner (AWS, GCP, GitHub, Stripe, AI API keys, JWTs, private keys…) |
| `scan_url_for_secrets(url)` | Fetch a URL then scan for hardcoded secrets |
| `generate_osint_dorks(target)` | Generate Google + Shodan dork queries, high-value ports, and API probe paths |
| `search_shodan(query, limit)` | Shodan host search (requires `SHODAN_API_KEY`) |

> **Authorised use only.** Only target domains you own or have explicit written permission to test.

## Resources

| URI | Description |
|-----|-------------|
| `info://server` | Server status and configured API keys |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `NVD_API_KEY` | Optional | NIST NVD API key — raises rate limit from 5 to 50 req/30s |
| `VULNCHECK_API_KEY` | Required for VulnCheck tools | VulnCheck API token |
| `SHODAN_API_KEY` | Required for `search_shodan` | Shodan API key |

## Installation

```bash
pip install -e .
```

## Running

```bash
python server.py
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
# Full OSINT recon (RDAP + CT + Wayback + email + MS tenant, all concurrent)
osint_domain_recon("example.com")

# Individual OSINT tools
whois_rdap_lookup("example.com")
whois_rdap_lookup("1.1.1.1")
search_certificate_transparency("example.com")
search_wayback_machine("example.com", limit=50)
check_email_security("example.com")
probe_microsoft_tenant("example.com")

# Secret scanning
scan_text_for_secrets("AKIAIOSFODNN7EXAMPLE secret=abc123", source="config.yaml")
scan_url_for_secrets("https://example.com/config.js")

# Dork generation + Shodan search
generate_osint_dorks("example.com")
search_shodan("hostname:example.com port:443")
```

```
# Extract IOCs from a threat report webpage or PDF
extract_iocs_from_url("https://example.com/threat-report.pdf")
extract_iocs_from_url("https://example.com/blog/apt-campaign")
extract_iocs_from_file("/reports/malware-analysis.pdf")

# Single CVE attack graph (Mermaid + Graphviz DOT)
build_attack_graph("CVE-2021-44228")

# Multi-CVE campaign graph showing shared TTPs
build_multi_cve_graph(["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-4104"])

# CVE lookups
get_cve("CVE-2024-3400")
get_cve_with_ttps("CVE-2023-44487")

# ATT&CK exploration
get_attack_technique("T1190")
search_attack_techniques("phishing", tactic="initial-access")
get_attack_tactic("lateral-movement")
```

## Rendering the Mermaid Output

Paste the `mermaid` field value into any of these:
- [mermaid.live](https://mermaid.live) — online live editor
- GitHub / GitLab markdown (fenced ` ```mermaid ` block)
- VS Code with the [Mermaid Preview](https://marketplace.visualstudio.com/items?itemName=bierner.markdown-mermaid) extension

## Rendering the Graphviz DOT Output

```bash
# Install Graphviz
apt install graphviz   # Debian/Ubuntu
brew install graphviz  # macOS

# Render to SVG or PNG
echo '<dot output>' > graph.dot
dot -Tsvg graph.dot -o graph.svg
dot -Tpng graph.dot -o graph.png
```
