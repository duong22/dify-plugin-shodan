## Privacy Policy

This plugin connects Dify to Shodan's services. It has no other backend and does not collect, store or share data with anyone other than Shodan.

### Data Collection

The plugin does not collect personal data (name, email, phone number, etc.) and has no analytics or telemetry.

It only processes the tool inputs you or your Dify app provide, and sends them to Shodan to perform the lookup:

| Tool | Data sent | Sent to |
|---|---|---|
| InternetDB Lookup | IP address | `https://internetdb.shodan.io` |
| Host Lookup | IP address, Shodan API key | `https://api.shodan.io` |
| Search | Search query text, page number, Shodan API key | `https://api.shodan.io` |
| CTL Certificates | Domain name | `https://ctl.shodan.io` |
| CVE Lookup | CVE ID | `https://cvedb.shodan.io` |
| Credential check | Shodan API key | `https://api.shodan.io/api-info` |

Like any HTTPS request, these requests also expose the IP address of the server running the Dify plugin daemon to Shodan.

**Shodan API key (optional):**

- It is stored by Dify as an encrypted secret credential, not by this plugin.
- It is sent only to `api.shodan.io`: for Host Lookup, Search and the credential check when you save it. It is never sent to InternetDB, CTL or CVEDB, which do not need it.
- The plugin never logs the key, and never includes it in tool output or error messages.

### Data Usage

Inputs are used only to make the requested Shodan API call. Results are returned to your Dify app and are not stored or forwarded anywhere else by the plugin.

The plugin contacts no service other than Shodan. Shodan's handling of requests is governed by:

- Shodan Privacy Policy: https://account.shodan.io/privacy
- Shodan Terms of Service: https://account.shodan.io/terms

Search queries and lookups may be recorded by Shodan and associated with your API key or account, according to Shodan's policies.

### Data Retention

The plugin keeps no data: nothing is cached or written to disk, and each request is handled in memory and discarded.

- Tool results may be kept in your Dify app's conversation or workflow logs, under your Dify workspace's retention settings.
- To remove the API key, delete the credential in Dify under **Tools → Shodan**.
- Retention of data received by Shodan is governed by Shodan's privacy policy; contact Shodan for deletion requests.

### Contact

For privacy questions about this plugin, contact the plugin author, "Shodan - thaiduong.dinh@shodan.io". 
