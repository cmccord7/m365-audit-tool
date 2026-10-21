"""graph.py - Small wrapper around Microsoft Graph: auth header, paging, throttling, errors."""
import time
import requests
import config
from auth import get_access_token


class GraphError(Exception):
    """Raised when Graph returns an error, keeping the HTTP status so checks can react to it."""
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class GraphClient:
    def __init__(self):
        # Get one token up front and reuse it for every call (valid ~1 hour)
        self.headers = {"Authorization": f"Bearer {get_access_token()}"}

    def get(self, path, params=None, max_retries=3):
        """GET a single page. 'path' can be '/users' or a full URL (used for nextLink paging)."""
        url = path if path.startswith("http") else f"{config.GRAPH_URL}{path}"

        for attempt in range(max_retries + 1):
            response = requests.get(url, headers=self.headers, params=params, timeout=30)

            # 429 = throttled. Wait as long as Graph tells us, then try again.
            if response.status_code == 429 and attempt < max_retries:
                wait = int(response.headers.get("Retry-After", 5))
                print(f"  Throttled by Graph, waiting {wait}s...")
                time.sleep(wait)
                continue

            if response.ok:
                return response.json()

            # Any other error: pull Graph's error message out and raise it
            try:
                message = response.json()["error"]["message"]
            except (ValueError, KeyError):
                message = response.text
            raise GraphError(response.status_code, message)

    def get_all(self, path, params=None):
        """GET every page of a list endpoint and return one combined list."""
        data = self.get(path, params)
        results = data.get("value", [])

        # nextLink already contains the original query parameters, so no params on later pages
        while "@odata.nextLink" in data:
            data = self.get(data["@odata.nextLink"])
            results.extend(data.get("value", []))

        return results