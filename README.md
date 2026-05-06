# Security Intelligence MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server combining **CVE intelligence**, **MITRE ATT&CK** TTPs, **attack graph visualisation**, **IOC extraction**, **OSINT domain reconnaissance**, and **real-time global intelligence** from WorldMonitor.

---

## Tools

### CVE tools

| Tool | Description |
|------|-------------|
| `get_cve(cve_id)` | Fetch from NIST NVD + VulnCheck, merged |
| `get_cve_nist(cve_id)` | CVSS, severity, weaknesses, references |
| `get_cve_vulncheck(cve_id)` | Exploits, EPSS score, KEV status |
| `search_cves_nist(keyword, results_per_page, severity)` | Keyword search with severity filter |

### MITRE ATT&CK tools

| Tool | Description |
|------|-------------|
| `get_attack_technique(technique_id)` | Fetch technique by ID, e.g. `T1190`, `T1059.001` |
| `search_attack_techniques(keyword, tactic, limit)` | Keyword + tactic filter search |
| `get_attack_tactic(tactic)` | All techniques for a tactic, e.g. `initial-access` |
| `get_cve_with_ttps(cve_id)` | CVE details + matched ATT&CK techniques |

### Attack graph tools

| Tool | Description |
|------|-------------|
| `build_attack_graph(cve_id)` | Single CVE → CWE → techniques → tactics graph |
| `build_multi_cve_graph(cve_ids)` | Multi-CVE campaign graph showing shared TTPs |

Both return **`nodes`/`edges`** JSON, **`mermaid`** diagram source, and **Graphviz DOT** source.

**Node colours:** CVE=red, Technique=blue, Sub-technique=light blue, Tactic=green, Weakness=purple

### IOC extraction tools

| Tool | Description |
|------|-------------|
| `extract_iocs_from_url(url)` | Fetch URL (webpage or PDF) and extract IOCs |
| `extract_iocs_from_file(file_path)` | Extract IOCs from a local PDF or text file |

Handles defanged IOCs (`hxxp`, `[.]`, `(.)`). Extracts: `ipv4`, `ipv6`, `urls`, `domains`, `emails`, `md5`, `sha1`, `sha256`, `sha512`, `cves`, `registry_keys`.

### OSINT tools

Ported from [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) (MIT). **Authorised use only.**

| Tool | Description |
|------|-------------|
| `osint_domain_recon(domain)` | All-in-one: RDAP + CT logs + Wayback + email + MS tenant (concurrent) |
| `whois_rdap_lookup(target)` | RDAP for domain or IP — registrar, nameservers, dates |
| `search_certificate_transparency(domain, limit)` | crt.sh subdomain discovery |
| `search_wayback_machine(domain, limit)` | Wayback CDX API — historical URLs, flags interesting paths |
| `check_email_security(domain)` | SPF / DMARC / DKIM audit with spoofing risk score |
| `probe_microsoft_tenant(domain)` | Entra tenant GUID, federation type, ADFS, SharePoint |
| `scan_text_for_secrets(text, source)` | 48-pattern secret scanner (AWS, GCP, GitHub, AI APIs, JWTs…) |
| `scan_url_for_secrets(url)` | Fetch URL then scan for secrets |
| `generate_osint_dorks(target)` | Google + Shodan dork templates, 16 high-value ports, 30 API paths |
| `search_shodan(query, limit)` | Shodan host search (requires `SHODAN_API_KEY`) |

### WorldMonitor tools

Powered by [koala73/worldmonitor](https://github.com/koala73/worldmonitor) (AGPL-3.0). Requires `WORLDMONITOR_API_KEY`.

#### Cache-read tools (near real-time, <1s)

| Tool | Data sources |
|------|-------------|
| `wm_get_market_data(focus)` | Stocks, crypto, commodities — Finnhub, Yahoo Finance, CoinGecko |
| `wm_get_conflict_events(region, limit)` | Armed conflict events — UCDP, ACLED |
| `wm_get_aviation_data(focus)` | ADS-B tracking, NOTAMs — OpenSky, AviationStack, ICAO |
| `wm_get_climate_data(focus)` | Anomalies, disasters, CO2, ocean, sea ice — ReliefWeb, NOAA |
| `wm_get_cyber_threats(focus)` | Threat actors, advisories, DDoS — Cloudflare Radar |
| `wm_get_economic_data(focus, region)` | IMF WEO, FRED, Eurostat, BIS, trade, consumer prices |
| `wm_get_natural_events(event_type, limit)` | Earthquakes, wildfires, floods |
| `wm_get_sanctions_data(focus)` | Sanctioned entities, pressure indices |
| `wm_get_supply_chain_data(focus)` | Chokepoints, shipping stress — AISStream, PortWatch |
| `wm_get_military_data(focus)` | Military flights, theater posture, USNI fleet |
| `wm_get_seismology_data(min_magnitude, limit)` | Earthquake events |
| `wm_get_wildfire_data(region, limit)` | Satellite fire detections — NASA FIRMS |
| `wm_get_radiation_data(region)` | Environmental radiation sensors |
| `wm_get_displacement_data(region)` | Refugee and displacement data — UNHCR |
| `wm_get_prediction_markets(focus)` | Geopolitical odds — Polymarket |
| `wm_get_unrest_events(region, limit)` | Protests, riots, strikes |
| `wm_get_gpsjam_data()` | GPS jamming/spoofing zones — Wingbits |
| `wm_get_weather_alerts(region)` | Severe weather alerts |
| `wm_get_energy_data(focus)` | Oil inventories, gas, SPR — EIA |
| `wm_get_health_data(focus)` | Disease outbreaks, VPD tracker |

#### AI/RPC tools (LLM-synthesised, up to 30s)

| Tool | Description |
|------|-------------|
| `wm_get_world_brief(focus)` | AI global intelligence brief across all domains |
| `wm_get_country_brief(country, focus)` | Per-country intelligence assessment |
| `wm_analyze_situation(query, domain_focus, geo_context)` | Cross-domain situational analysis |
| `wm_generate_forecasts(topic, timeframe, domains)` | Probabilistic geopolitical/economic forecasts |

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `NVD_API_KEY` | Optional | NIST NVD API key — raises rate limit from 5 to 50 req/30s |
| `VULNCHECK_API_KEY` | Optional | VulnCheck API token |
| `SHODAN_API_KEY` | Optional | Shodan API key — required for `search_shodan` |
| `WORLDMONITOR_API_KEY` | Optional | WorldMonitor API key — required for all `wm_*` tools |

Set these in `.env` (gitignored). The server reads them automatically via `python-dotenv`.

---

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
    "security-intel": {
      "command": "python",
      "args": ["/path/to/server.py"]
    }
  }
}
```

API keys are loaded from `.env` in the same directory — no need to pass them in the Claude Desktop config.

---

## Example Usage

```
# WorldMonitor — real-time global intelligence
wm_get_world_brief()
wm_get_country_brief("Iran", focus="military,sanctions")
wm_analyze_situation("What is the threat posture in the Red Sea?", domain_focus="maritime,military")
wm_generate_forecasts("Taiwan Strait escalation", timeframe="90d")
wm_get_conflict_events(region="Middle East")
wm_get_supply_chain_data(focus="chokepoints")
wm_get_gpsjam_data()
wm_get_military_data(focus="flights")

# OSINT domain recon
osint_domain_recon("example.com")
check_email_security("example.com")
probe_microsoft_tenant("example.com")
search_certificate_transparency("example.com")

# Secret scanning
scan_text_for_secrets("AKIAIOSFODNN7EXAMPLE", source="config.yaml")
scan_url_for_secrets("https://example.com/config.js")
generate_osint_dorks("example.com")
search_shodan("hostname:example.com port:443")

# CVE + ATT&CK
get_cve("CVE-2021-44228")
get_cve_with_ttps("CVE-2021-44228")
build_attack_graph("CVE-2021-44228")
build_multi_cve_graph(["CVE-2021-44228", "CVE-2021-45046"])

# IOC extraction
extract_iocs_from_url("https://example.com/threat-report.pdf")
extract_iocs_from_file("/reports/malware-analysis.pdf")
```

---

## Rendering Mermaid / Graphviz Output

**Mermaid** — paste `mermaid` field into:
- [mermaid.live](https://mermaid.live)
- GitHub / GitLab fenced ` ```mermaid ` block

**Graphviz DOT** — render locally:
```bash
echo '<dot output>' > graph.dot
dot -Tsvg graph.dot -o graph.svg
```
