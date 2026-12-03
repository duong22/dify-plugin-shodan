from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from utils.shodan_api import describe_service, require_api_key, shodan_get, summarize_host, validate_ip

HOST_URL = "https://api.shodan.io/shodan/host/{ip}"


class HostLookupTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage]:
        api_key = require_api_key(self.runtime.credentials)
        ip = validate_ip(tool_parameters.get("ip", ""))
        data = shodan_get(HOST_URL.format(ip=ip), params={"key": api_key}, not_found_ok=True)

        if data is None:
            yield self.create_text_message(f"Shodan has no information about {ip}.")
            yield self.create_json_message({"ip": ip, "found": False})
            return

        result = {"found": True, **summarize_host(data)}
        yield self.create_text_message(_summarize(result))
        yield self.create_json_message(result)


def _summarize(result: dict[str, Any]) -> str:
    def fmt(values: list) -> str:
        return ", ".join(map(str, values)) if values else "none"

    lines = [
        f"Host Lookup results for {result['ip']}:",
        f"- Org: {result['org'] or 'n/a'} | ISP: {result['isp'] or 'n/a'} | ASN: {result['asn'] or 'n/a'} | Country: {result['country'] or 'n/a'}",
        f"- Hostnames: {fmt(result['hostnames'])}",
        f"- Open ports ({len(result['ports'])}): {fmt(result['ports'])}",
        f"- Vulnerabilities ({len(result['vulns'])}): {fmt(result['vulns'])}",
        "- Services:",
        *(f"  - {describe_service(s)}" for s in result["services"]),
    ]
    return "\n".join(lines)
