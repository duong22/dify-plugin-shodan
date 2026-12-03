from typing import Any

from dify_plugin import ToolProvider
from dify_plugin.errors.tool import ToolProviderCredentialValidationError

from utils.shodan_api import API_INFO_URL, shodan_get


class ShodanProvider(ToolProvider):

    def _validate_credentials(self, credentials: dict[str, Any]) -> None:
        # The key is optional: InternetDB, CTL and CVEDB tools work without it
        api_key = (credentials.get("api_key") or "").strip()
        if not api_key:
            return
        try:
            shodan_get(API_INFO_URL, params={"key": api_key})
        except Exception as e:
            raise ToolProviderCredentialValidationError(str(e))
