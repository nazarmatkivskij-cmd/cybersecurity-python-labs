import os
import sys
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT: tuple[float, float] = (3.05, 10.0)


def build_headers() -> dict[str, str]:
    """Сформувати HTTP-заголовки для запиту до NVD API."""
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def _emit_error(message: str) -> None:
    """Вивести повідомлення про помилку в stderr без зайвих деталей."""
    print(f"Помилка клієнта NVD: {message}", file=sys.stderr)


def fetch_response(cve_id: str) -> dict[str, Any]:
    """Виконати один GET-запит до NVD CVE API 2.0 та повернути словник відповіді."""
    headers = build_headers()
    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout as exc:
        _emit_error("перевищено час очікування відповіді від NVD API.")
        raise RuntimeError("NVD API timeout") from exc
    except requests.exceptions.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else None
        if status_code is not None:
            _emit_error(f"HTTP-помилка запиту до NVD API (статус {status_code}).")
        else:
            _emit_error("HTTP-помилка запиту до NVD API.")
        raise RuntimeError("NVD API HTTP error") from exc
    except requests.exceptions.RequestException as exc:
        _emit_error("не вдалося виконати мережевий запит до NVD API.")
        raise RuntimeError("NVD API request failed") from exc

    if response.status_code != 200:
        _emit_error(f"неочікуваний HTTP-статус {response.status_code}.")
        raise RuntimeError(f"Unexpected HTTP status: {response.status_code}")

    try:
        data = response.json()
    except (requests.exceptions.JSONDecodeError, ValueError) as exc:
        _emit_error("некоректний JSON у відповіді NVD API.")
        raise RuntimeError("Invalid JSON from NVD API") from exc

    if not isinstance(data, dict):
        _emit_error("неочікувана структура JSON-відповіді NVD API.")
        raise RuntimeError("Invalid JSON root structure")  # noqa: TRY004

    return data
