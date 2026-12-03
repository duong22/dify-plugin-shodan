from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage
from dify_plugin.errors.model import InvokeBadRequestError

from utils.shodan_api import describe_service, require_api_key, shodan_get, summarize_match

SEARCH_URL = "https://api.shodan.io/shodan/host/search"
TEXT_PREVIEW = 10


class SearchTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage]:
        api_key = require_api_key(self.runtime.credentials)
        query = (tool_parameters.get("query") or "").strip()
        if not query:
            raise InvokeBadRequestError("The search query must not be empty.")
        page = _parse_page(tool_parameters.get("page"))

        data = shodan_get(SEARCH_URL, params={"key": api_key, "query": query, "page": page})
        matches = [summarize_match(m) for m in data.get("matches") or []]
        result = {"query": query, "page": page, "total": data.get("total") or 0, "count": len(matches), "matches": matches}

        yield self.create_text_message(_summarize(result))
        yield self.create_json_message(result)


def _parse_page(value: Any) -> int:
    if value in (None, ""):
        return 1
    try:
        page = int(value)
    except (TypeError, ValueError):
        raise InvokeBadRequestError(f"Invalid page number: '{value}'")
    if page < 1:
        raise InvokeBadRequestError("The page number must be 1 or greater.")
    return page


def _summarize(result: dict[str, Any]) -> str:
    lines = [
        f"Search results for '{result['query']}':",
        f"- Total results: {result['total']:,} (page {result['page']}, {result['count']} matches on this page)",
    ]
    if result["matches"]:
        lines.append("- Matches:")
    for m in result["matches"][:TEXT_PREVIEW]:
        where = ", ".join(v for v in (m["org"], m["country"]) if v)
        lines.append(f"  - {m['ip']} {describe_service(m)}" + (f" ({where})" if where else ""))
    if result["count"] > TEXT_PREVIEW:
        lines.append(f"  ... {result['count'] - TEXT_PREVIEW} more matches in the JSON output.")
    return "\n".join(lines)
