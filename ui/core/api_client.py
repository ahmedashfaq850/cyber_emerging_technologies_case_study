"""Thin HTTP client for the Acme API. The UI never touches the database - every
read and write goes through the API, which enforces RBAC server-side."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

API_BASE_URL = os.getenv("UI_API_BASE_URL", "http://127.0.0.1:8000").rstrip("/") + "/api/v1"
TIMEOUT = httpx.Timeout(90.0, connect=5.0)


@dataclass
class ApiError(Exception):
    status: int
    code: str
    message: str
    details: Any = None
    request_id: str | None = None

    def __str__(self) -> str:
        return self.message


class ApiClient:
    def __init__(self, token: str | None = None) -> None:
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            with httpx.Client(base_url=API_BASE_URL, timeout=TIMEOUT, headers=self._headers) as client:
                response = client.request(method, path, **kwargs)
        except httpx.ConnectError as exc:
            raise ApiError(0, "api_unreachable", f"Cannot reach the API at {API_BASE_URL}.") from exc
        except httpx.TimeoutException as exc:
            raise ApiError(0, "api_timeout", "The API did not respond in time.") from exc
        if response.status_code == 204:
            return None
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.is_error:
            err = body.get("error", {}) if isinstance(body, dict) else {}
            raise ApiError(response.status_code, err.get("code", "http_error"),
                           err.get("message", f"Request failed ({response.status_code})."),
                           err.get("details"), err.get("request_id"))
        return body

    def get_bytes(self, path: str, **params: Any) -> bytes:
        """Binary download (report export). Errors are raised like JSON calls."""
        try:
            with httpx.Client(base_url=API_BASE_URL, timeout=TIMEOUT, headers=self._headers) as client:
                response = client.get(path, params=params)
        except httpx.HTTPError as exc:
            raise ApiError(0, "api_unreachable", f"Cannot reach the API at {API_BASE_URL}.") from exc
        if response.is_error:
            raise ApiError(response.status_code, "http_error", f"Export failed ({response.status_code}).")
        return response.content

    def upload(self, path: str, filename: str, data: bytes) -> Any:
        return self._request("POST", path, files={"file": (filename, data)})

    def get(self, path: str, **params: Any) -> Any:
        return self._request("GET", path, params={k: v for k, v in params.items() if v not in (None, "")})

    def post(self, path: str, json: Any | None = None) -> Any:
        return self._request("POST", path, json=json)

    def patch(self, path: str, json: Any) -> Any:
        return self._request("PATCH", path, json=json)

    def put(self, path: str, json: Any) -> Any:
        return self._request("PUT", path, json=json)
