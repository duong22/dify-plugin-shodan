from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from utils.shodan_api import shodan_get, validate_ip

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
FIELDS = ("ports", "hostnames", "cpes", "tags", "vulns")


class InternetDBLookupTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage]:
        ip = validate_ip(tool_parameters.get("ip", ""))
        data = shodan_get(INTERNETDB_URL.format(ip=ip), not_found_ok=True)

        if data is None:
            yield self.create_text_message(f"InternetDB has no data for {ip}.")
            yield self.create_json_message({"ip": ip, "found": False, **{f: [] for f in FIELDS}})
            return

        result = {"ip": ip, "found": True, **{f: data.get(f) or [] for f in FIELDS}}
        yield self.create_text_message(_summarize(result))
        yield self.create_json_message(result)


def _summarize(result: dict[str, Any]) -> str:
    def fmt(values: list) -> str:
        return ", ".join(map(str, values)) if values else "none"

    return (
        f"InternetDB results for {result['ip']}:\n"
        f"- Open ports ({len(result['ports'])}): {fmt(result['ports'])}\n"
        f"- Hostnames: {fmt(result['hostnames'])}\n"
        f"- Tags: {fmt(result['tags'])}\n"
        f"- CPEs: {fmt(result['cpes'])}\n"
        f"- Vulnerabilities ({len(result['vulns'])}): {fmt(result['vulns'])}"
    )
