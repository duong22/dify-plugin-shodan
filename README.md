## Shodan

Website: [shodan.io](https://www.shodan.io/) · Author: duong22 · Type: tool · Source: [github.com/duong22/dify-plugin-shodan](https://github.com/duong22/dify-plugin-shodan) · Contact: thaiduong.dinh@shodan.io

### Description

A [Shodan](https://www.shodan.io/) plugin for Dify. Query Shodan from Dify workflows and agents: look up what is exposed on an IP address, search Shodan, discover certificates and subdomains from Certificate Transparency logs, and assess CVEs with CVSS, EPSS and CISA KEV data.

Every tool returns a short text summary plus structured JSON, kept compact so it fits comfortably in an LLM context (no raw banners, HTML, favicons or certificate chains).

### Tools

| Tool | What it does | API key | Shodan endpoint |
|---|---|---|---|
| **InternetDB Lookup** | Open ports, hostnames, CPEs, tags and known CVEs for an IP. Fast and free. | No | `internetdb.shodan.io/{ip}` |
| **Host Lookup** | Org, ISP, ASN, country, ports, hostnames, CVEs and per-service port / transport / product / version for an IP. | **Yes** | `api.shodan.io/shodan/host/{ip}` |
| **Search** | Search Shodan with [filter syntax](https://www.shodan.io/search/filters), 100 results per page, with the total count. **Uses query credits.** | **Yes** | `api.shodan.io/shodan/host/search` |
| **CTL Certificates** | Certificates for a domain from Certificate Transparency logs, deduplicated, with `days_to_expiry`, `expired` and `wildcard` flags. Can return just the hostnames (subdomain discovery). | No | `ctl.shodan.io/api/v1/domain/{domain}` |
| **CVE Lookup** | Summary, CVSS, EPSS probability/percentile, CISA KEV status and references for a CVE ID. | No | `cvedb.shodan.io/cve/{cve_id}` |

### Setup

1. Install the plugin from the Dify Marketplace (or upload the `.difypkg`).
2. Open **Tools → Shodan → Authorize**, enter a name, and click **Save**. **This step is required even without an API key**, because Dify only runs a plugin's tools once an authorization has been saved.
3. *(Optional)* Enter your Shodan API key from [account.shodan.io](https://account.shodan.io/) in the same dialog. It is verified against `api.shodan.io/api-info` when saved.

The API key itself is optional. With an authorization that has no key, **InternetDB Lookup**, **CTL Certificates** and **CVE Lookup** work fully; **Host Lookup** and **Search** return a clear error asking for a key. You can add the key to the authorization later.

**About credits:** Search queries that use filters, and every page after the first, consume Shodan query credits. Host Lookup does not. Check your remaining credits at [account.shodan.io](https://account.shodan.io/).

### Network access

The plugin makes outbound HTTPS (port 443) requests to these Shodan hosts only:

| Host | Used by |
|---|---|
| `internetdb.shodan.io` | InternetDB Lookup |
| `api.shodan.io` | Host Lookup, Search, API key check |
| `ctl.shodan.io` | CTL Certificates |
| `cvedb.shodan.io` | CVE Lookup |

On self-hosted Dify, the plugin runtime must be able to reach these hosts. If outbound traffic goes through a firewall or proxy, allow them there.

### Usage

#### In an Agent

Add the Shodan tools to an Agent app and ask in natural language, for example:

- "What is exposed on 1.1.1.1, and are any of its CVEs in the CISA KEV catalog?"
  → `internetdb_lookup`, then `cve_lookup` for each CVE
- "Which nginx versions does 203.0.113.10 run?" → `host_lookup`
- "List subdomains of example.com from certificate logs and tell me which certificates expire within 30 days." → `ctl_certificates`
- "How many exposed Elasticsearch servers are there in Germany?" → `search` with `product:elastic country:DE`

#### In a Workflow

Add a tool node and pick one of the Shodan tools. Use the node's `json` output in later nodes, for example `vulns` from InternetDB Lookup, or `certificates[].expired` from CTL Certificates.

#### Parameters

| Tool | Parameters |
|---|---|
| InternetDB Lookup | `ip` (IPv4 or IPv6) |
| Host Lookup | `ip` (IPv4 or IPv6) |
| Search | `query` (required), `page` (default 1) |
| CTL Certificates | `domain` (required), `mode` = `certificates` (default) or `hostnames`, `limit` (1-1000, default 100) |
| CVE Lookup | `cve_id`, e.g. `CVE-2021-44228` |

#### Notes

- Domains such as `https://*.Example.com/path` are normalized to `example.com`.
- CTL lookups of very large domains (for example `google.com`, with thousands of certificates) can take a while; CTL requests time out after 90 seconds (30 seconds for the other tools). Totals always cover all results; only the returned list is limited by `limit`.
- A "no data" result (`"found": false`) is not an error: Shodan simply has no record for that IP or CVE.

### Error messages

| Situation | Message |
|---|---|
| HTTP 400 | Shodan rejected the input; check the search query syntax. |
| HTTP 401 | The Shodan API key is missing or invalid. |
| HTTP 403 | Your Shodan plan does not allow this request (membership or credits). |
| HTTP 404 | No data (returned as `found: false` where applicable). |
| HTTP 429 | Rate limited by Shodan; wait and retry. |
| HTTP 5xx | Shodan is temporarily unavailable. |
| Timeout | No response within 30 seconds (90 seconds for CTL Certificates). |
| Invalid input | The IP address, domain, CVE ID, page or limit is not valid. |

### Privacy

See [PRIVACY.md](PRIVACY.md) for exactly what data is sent to Shodan.

### Terms of use

This plugin uses the Shodan API. Use of Shodan data is subject to the [Shodan Terms of Service](https://account.shodan.io/terms). Only investigate systems you are authorized to assess.

### Support

Questions or issues: thaiduong.dinh@shodan.io
