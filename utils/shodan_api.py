import ipaddress
import re
from typing import Any

import requests
from dify_plugin.errors.model import (
    InvokeAuthorizationError,
    InvokeBadRequestError,
    InvokeConnectionError,
    InvokeRateLimitError,
    InvokeServerUnavailableError,
)

TIMEOUT = 30
API_INFO_URL = "https://api.shodan.io/api-info"

STATUS_ERRORS = {
    400: (InvokeBadRequestError, "Bad request: Shodan rejected the input (check the search query syntax)."),
    401: (InvokeAuthorizationError, "Unauthorized: the Shodan API key is missing or invalid."),
    403: (InvokeAuthorizationError, "Forbidden: your Shodan plan does not allow this request (check membership/credits)."),
    404: (InvokeBadRequestError, "Not found: Shodan has no data for this resource."),
    429: (InvokeRateLimitError, "Rate limited by Shodan: too many requests, please wait and retry."),
}


def validate_ip(value: str) -> str:
    value = (value or "").strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise InvokeBadRequestError(f"Invalid IP address: '{value}'")


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def validate_domain(value: str) -> str:
    """Normalize 'https://*.Example.com/path' to 'example.com' and reject anything that isn't a hostname."""
    domain = (value or "").strip().lower()
    domain = re.sub(r"^[a-z]+://", "", domain).split("/")[0].split(":")[0].rstrip(".")
    domain = domain.removeprefix("*.")
    if not DOMAIN_RE.match(domain):
        raise InvokeBadRequestError(f"Invalid domain: '{value}'")
    return domain


def parse_limit(value: Any, default: int, maximum: int) -> int:
    if value in (None, ""):
        return default
    try:
        limit = int(value)
    except (TypeError, ValueError):
        raise InvokeBadRequestError(f"Invalid limit: '{value}'")
    if not 1 <= limit <= maximum:
        raise InvokeBadRequestError(f"The limit must be between 1 and {maximum}.")
    return limit


def require_api_key(credentials: dict[str, Any]) -> str:
    api_key = (credentials.get("api_key") or "").strip()
    if not api_key:
        raise InvokeAuthorizationError(
            "This tool requires a Shodan API key. Add one in the Shodan plugin's authorization settings "
            "(InternetDB, CTL Certificates and CVE Lookup work without a key)."
        )
    return api_key


def summarize_service(banner: dict[str, Any]) -> dict[str, Any]:
    return {
        "port": banner.get("port"),
        "transport": banner.get("transport"),
        "product": banner.get("product"),
        "version": banner.get("version"),
    }


def summarize_host(host: dict[str, Any]) -> dict[str, Any]:
    """Compact view of a /shodan/host/{ip} response: no raw banners, HTML, favicons or certificates."""
    services = [summarize_service(b) for b in host.get("data") or []]
    vulns = set(host.get("vulns") or [])
    for banner in host.get("data") or []:
        vulns.update((banner.get("vulns") or {}).keys())
    return {
        "ip": host.get("ip_str"),
        "org": host.get("org"),
        "isp": host.get("isp"),
        "asn": host.get("asn"),
        "country": host.get("country_name"),
        "ports": sorted(host.get("ports") or {s["port"] for s in services if s["port"] is not None}),
        "hostnames": host.get("hostnames") or [],
        "vulns": sorted(vulns),
        "services": sorted(services, key=lambda s: (s["port"] or 0, s["transport"] or "")),
    }


def summarize_match(banner: dict[str, Any]) -> dict[str, Any]:
    """Compact view of one search match (a single service banner)."""
    return {
        "ip": banner.get("ip_str"),
        "org": banner.get("org"),
        "isp": banner.get("isp"),
        "asn": banner.get("asn"),
        "country": (banner.get("location") or {}).get("country_name"),
        "hostnames": banner.get("hostnames") or [],
        "vulns": sorted((banner.get("vulns") or {}).keys()),
        **summarize_service(banner),
    }


def describe_service(service: dict[str, Any]) -> str:
    name = " ".join(str(v) for v in (service.get("product"), service.get("version")) if v)
    return f"{service.get('port')}/{service.get('transport') or 'tcp'}" + (f" {name}" if name else "")


def shodan_get(
    url: str, params: dict[str, Any] | None = None, not_found_ok: bool = False, timeout: int = TIMEOUT
) -> Any:
    """
    GET a Shodan endpoint and return the decoded JSON.
    Returns None on 404 when not_found_ok is True.
    Error messages never include the request URL, since it may carry the API key.
    """
    try:
        response = requests.get(url, params=params, timeout=timeout)
    except requests.Timeout:
        raise InvokeConnectionError(f"Request to Shodan timed out after {timeout}s.")
    except requests.RequestException as e:
        # str(e) can contain the full URL including ?key=..., so only report the type
        raise InvokeConnectionError(f"Could not connect to Shodan ({type(e).__name__}).")

    if response.status_code == 404 and not_found_ok:
        return None
    if response.status_code in STATUS_ERRORS:
        error, message = STATUS_ERRORS[response.status_code]
        raise error(message)
    if not response.ok:
        raise InvokeServerUnavailableError(f"Shodan returned HTTP {response.status_code}.")

    try:
        return response.json()
    except ValueError:
        raise InvokeServerUnavailableError("Shodan returned a response that is not valid JSON.")
