import time
from collections.abc import Generator
from datetime import datetime, timezone
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from utils.shodan_api import parse_limit, shodan_get, validate_domain

CERTIFICATES_URL = "https://ctl.shodan.io/api/v1/domain/{domain}"
HOSTNAMES_URL = "https://ctl.shodan.io/api/v1/domain/{domain}/hostnames"
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_SANS = 20
TEXT_PREVIEW = 10
CTL_TIMEOUT = 90


class CTLCertificatesTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage]:
        domain = validate_domain(tool_parameters.get("domain", ""))
        limit = parse_limit(tool_parameters.get("limit"), DEFAULT_LIMIT, MAX_LIMIT)

        if tool_parameters.get("mode") == "hostnames":
            yield from self._hostnames(domain, limit)
        else:
            yield from self._certificates(domain, limit)

    def _hostnames(self, domain: str, limit: int) -> Generator[ToolInvokeMessage]:
        hostnames = sorted(set(shodan_get(HOSTNAMES_URL.format(domain=domain), not_found_ok=True, timeout=CTL_TIMEOUT) or []))
        result = {"domain": domain, "mode": "hostnames", "total": len(hostnames), "returned": min(limit, len(hostnames)), "hostnames": hostnames[:limit]}

        if not hostnames:
            text = f"No hostnames found in Certificate Transparency logs for {domain}."
        else:
            text = (
                f"CTL Hostnames results for {domain}:\n"
                f"- Hostnames found: {len(hostnames)}" + (f" (showing {limit})" if len(hostnames) > limit else "") + "\n"
            )
            text += "\n".join(f"  - {h}" for h in hostnames[:limit])
        yield self.create_text_message(text)
        yield self.create_json_message(result)

    def _certificates(self, domain: str, limit: int) -> Generator[ToolInvokeMessage]:
        raw = shodan_get(CERTIFICATES_URL.format(domain=domain), not_found_ok=True, timeout=CTL_TIMEOUT) or []
        now = time.time()

        unique: dict[tuple, dict[str, Any]] = {}
        for cert in raw:
            key = (
                cert.get("subject_cn"),
                cert.get("issuer_cn"),
                cert.get("not_before"),
                cert.get("not_after"),
                tuple(sorted(cert.get("san_dns_names") or [])),
            )
            if key not in unique:
                unique[key] = _enrich(cert, now)
        certs = list(unique.values())
        certs.sort(key=lambda c: (c["not_after"] or "", c["not_before"] or ""), reverse=True)
        certs.sort(key=lambda c: c["expired"])

        result = {
            "domain": domain,
            "mode": "certificates",
            "total_raw": len(raw),
            "total_unique": len(certs),
            "valid": sum(not c["expired"] for c in certs),
            "expired": sum(c["expired"] for c in certs),
            "wildcard": sum(c["wildcard"] for c in certs),
            "returned": min(limit, len(certs)),
            "certificates": certs[:limit],
        }
        yield self.create_text_message(_summarize(result))
        yield self.create_json_message(result)


def _enrich(cert: dict[str, Any], now: float) -> dict[str, Any]:
    not_after = cert.get("not_after")
    sans = cert.get("san_dns_names") or []
    subject = cert.get("subject_cn") or ""
    days = int((not_after - now) // 86400) if isinstance(not_after, (int, float)) else None
    return {
        "hash": cert.get("hash"),
        "subject_cn": subject,
        "issuer_cn": cert.get("issuer_cn"),
        "not_before": _iso(cert.get("not_before")),
        "not_after": _iso(not_after),
        "days_to_expiry": days,
        "expired": days is not None and not_after < now,
        "wildcard": subject.startswith("*.") or any(s.startswith("*.") for s in sans),
        "san_count": len(sans),
        "san_dns_names": sans[:MAX_SANS],
    }


def _iso(timestamp: Any) -> str | None:
    if not isinstance(timestamp, (int, float)):
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _summarize(result: dict[str, Any]) -> str:
    if not result["total_unique"]:
        return f"No certificates found in Certificate Transparency logs for {result['domain']}."
    lines = [
        f"CTL Certificates results for {result['domain']}:",
        f"- Unique certificates: {result['total_unique']} ({result['valid']} valid, {result['expired']} expired, "
        f"{result['wildcard']} wildcard; {result['total_raw'] - result['total_unique']} duplicates removed)",
        "- Certificates:",
    ]
    for c in result["certificates"][:TEXT_PREVIEW]:
        if c["days_to_expiry"] is None:
            status = "expiry unknown"
        elif c["expired"]:
            status = f"expired {-c['days_to_expiry']}d ago"
        else:
            status = f"expires in {c['days_to_expiry']}d"
        issued = f"issued {c['not_before'][:16].replace('T', ' ')}, " if c["not_before"] else ""
        lines.append(f"  - {c['subject_cn']} ({c['issuer_cn']}, {issued}{status}, {c['san_count']} SANs)")
    if result["total_unique"] > TEXT_PREVIEW:
        lines.append(f"  ... JSON output contains {result['returned']} of {result['total_unique']} certificates.")
    return "\n".join(lines)
