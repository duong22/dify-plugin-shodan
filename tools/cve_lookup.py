import re
from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage
from dify_plugin.errors.model import InvokeBadRequestError

from utils.shodan_api import shodan_get

CVE_URL = "https://cvedb.shodan.io/cve/{cve_id}"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_REFERENCES = 10


class CVELookupTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage]:
        cve_id = (tool_parameters.get("cve_id") or "").strip().upper()
        if not CVE_RE.match(cve_id):
            raise InvokeBadRequestError(f"Invalid CVE ID: '{cve_id}'. Expected a format like CVE-2021-44228.")

        data = shodan_get(CVE_URL.format(cve_id=cve_id), not_found_ok=True)
        if data is None:
            yield self.create_text_message(f"No information found for {cve_id} in Shodan CVEDB.")
            yield self.create_json_message({"cve_id": cve_id, "found": False})
            return

        references = data.get("references") or []
        result = {
            "cve_id": data.get("cve_id") or cve_id,
            "found": True,
            "summary": data.get("summary"),
            "published_time": data.get("published_time"),
            "cvss": data.get("cvss"),
            "cvss_version": data.get("cvss_version"),
            "cvss_v2": data.get("cvss_v2"),
            "cvss_v3": data.get("cvss_v3"),
            "cvss_v4": data.get("cvss_v4"),
            "epss": data.get("epss"),
            "epss_percentile": data.get("ranking_epss"),
            "kev": bool(data.get("kev")),
            "ransomware_campaign": data.get("ransomware_campaign"),
            "propose_action": data.get("propose_action"),
            "references": references[:MAX_REFERENCES],
            "references_total": len(references),
        }
        yield self.create_text_message(_summarize(result))
        yield self.create_json_message(result)


def _severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "none"


def _summarize(result: dict[str, Any]) -> str:
    cvss = result["cvss"]
    epss = result["epss"]
    lines = [
        f"CVE Lookup results for {result['cve_id']}:",
        f"- Published: {result['published_time'] or 'n/a'}",
        f"- CVSS: {cvss if cvss is not None else 'n/a'} ({_severity(cvss)}"
        + (f", v{result['cvss_version']}" if result["cvss_version"] else "") + ")",
        f"- EPSS: {f'{epss:.2%}' if epss is not None else 'n/a'} probability of exploitation"
        + (f" (percentile {result['epss_percentile']:.2%})" if result["epss_percentile"] is not None else ""),
        f"- CISA KEV: {'yes, known exploited' if result['kev'] else 'no'}"
        + (f"; ransomware use: {result['ransomware_campaign']}" if result["kev"] and result["ransomware_campaign"] else ""),
    ]
    if result["kev"] and result["propose_action"]:
        lines.append(f"- KEV note: {result['propose_action']}")
    lines.append(f"- Summary: {result['summary'] or 'n/a'}")
    return "\n".join(lines)
