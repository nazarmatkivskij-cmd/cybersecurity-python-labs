import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests

from labs.lab04 import analysis, api_client, main
from shared import student


def _make_nvd_payload(
    *,
    cve_id: str = "CVE-2099-10001",
    vuln_status: str | None = "Analyzed",
    description_en: str | None = "Synthetic vulnerability for offline API testing.",
    base_score: Any = 8.5,
    attack_complexity: Any = "HIGH",
    version: Any = "3.1",
    vector: Any = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    source: Any = "nvd@nist.gov",
    include_metrics: bool = True,
) -> dict[str, Any]:
    """Створити синтетичний словник відповіді NVD API 2.0 для тестів."""
    cve_obj: dict[str, Any] = {"id": cve_id}
    if vuln_status is not None:
        cve_obj["vulnStatus"] = vuln_status
    if description_en is not None:
        cve_obj["descriptions"] = [{"lang": "en", "value": description_en}]

    if include_metrics:
        cvss_data: dict[str, Any] = {}
        if version is not None:
            cvss_data["version"] = version
        if vector is not None:
            cvss_data["vectorString"] = vector
        if attack_complexity is not None:
            cvss_data["attackComplexity"] = attack_complexity
        if base_score is not None:
            cvss_data["baseScore"] = base_score

        metric: dict[str, Any] = {"type": "Primary", "cvssData": cvss_data}
        if source is not None:
            metric["source"] = source
        cve_obj["metrics"] = {"cvssMetricV31": [metric]}

    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [{"cve": cve_obj}],
    }


def test_build_headers_without_and_with_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перевірити формування заголовків з NVD_API_KEY і без нього."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  test-secret-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "test-secret-key",
    }


def test_fetch_response_success_and_options(monkeypatch: pytest.MonkeyPatch) -> None:
    """Перевірити один GET-запит, timeout, allow_redirects=False та успішний JSON."""
    captured: dict[str, Any] = {}
    expected_payload = {"vulnerabilities": []}

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.raise_for_status.return_value = None
    mock_response.json.return_value = expected_payload

    def _fake_get(url: str, **kwargs: Any) -> MagicMock:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return mock_response

    monkeypatch.setenv("NVD_API_KEY", "key-123")
    monkeypatch.setattr(api_client.requests, "get", _fake_get)

    result = api_client.fetch_response("CVE-2099-10001")
    assert result == expected_payload
    assert captured["url"] == api_client.NVD_API_URL
    assert captured["kwargs"]["params"] == {"cveId": "CVE-2099-10001"}
    assert captured["kwargs"]["headers"] == {
        "Accept": "application/json",
        "apiKey": "key-123",
    }
    assert captured["kwargs"]["allow_redirects"] is False
    assert captured["kwargs"]["timeout"] == api_client.DEFAULT_TIMEOUT


@pytest.mark.parametrize(
    "side_effect",
    [
        requests.exceptions.Timeout("timed out"),
        requests.exceptions.RequestException("network down"),
    ],
)
def test_fetch_response_request_errors(
    monkeypatch: pytest.MonkeyPatch, side_effect: Exception
) -> None:
    """Перевірити обробку таймауту та мережевих помилок клієнта NVD."""

    def _failing_get(*args: Any, **kwargs: Any) -> Any:
        raise side_effect

    monkeypatch.setattr(api_client.requests, "get", _failing_get)
    with pytest.raises(RuntimeError):
        api_client.fetch_response("CVE-2099-10001")


def test_extract_record_not_found_does_not_mutate_payload() -> None:
    """Перевірити випадок порожнього масиву vulnerabilities без мутації вхідних даних."""
    payload: dict[str, Any] = {"vulnerabilities": []}
    snapshot = json.loads(json.dumps(payload))

    record = analysis.extract_record(payload, "CVE-2099-10001")
    assert record is None
    assert payload == snapshot


def test_variant_15_review_and_other_decisions() -> None:
    """Перевірити правила рішення 'review' та 'other' для варіанта 15."""
    review_payload = _make_nvd_payload(base_score=8.0, attack_complexity="HIGH")
    rec_review = analysis.extract_record(review_payload, "CVE-2099-10001")
    report_review = analysis.build_report(rec_review, "CVE-2099-10001", 15)
    assert report_review["decision"] == "review"
    assert report_review["observed"] == "HIGH"
    assert report_review["rule"] == {
        "threshold": 8.0,
        "field": "attackComplexity",
        "expected": "HIGH",
    }

    low_complexity_payload = _make_nvd_payload(base_score=9.8, attack_complexity="LOW")
    rec_low_ac = analysis.extract_record(low_complexity_payload, "CVE-2099-10001")
    assert (
        analysis.build_report(rec_low_ac, "CVE-2099-10001", 15)["decision"] == "other"
    )

    low_score_payload = _make_nvd_payload(base_score=7.9, attack_complexity="HIGH")
    rec_low_score = analysis.extract_record(low_score_payload, "CVE-2099-10001")
    assert (
        analysis.build_report(rec_low_score, "CVE-2099-10001", 15)["decision"]
        == "other"
    )


def test_build_report_status_precedence_and_insufficient_data() -> None:
    """Перевірити пріоритет станів: not_found -> rejected -> insufficient_data."""
    assert analysis.build_report(None, "CVE-2099-10001", 15)["decision"] == "not_found"

    rejected_payload = _make_nvd_payload(
        vuln_status="Rejected", base_score=9.8, attack_complexity="HIGH"
    )
    rejected_rec = analysis.extract_record(rejected_payload, "CVE-2099-10001")
    rejected_report = analysis.build_report(rejected_rec, "CVE-2099-10001", 15)
    assert rejected_report["decision"] == "rejected"
    assert rejected_report["score"] is None
    assert rejected_report["observed"] is None

    no_status_payload = _make_nvd_payload(
        vuln_status=None, base_score=9.8, attack_complexity="HIGH"
    )
    no_status_rec = analysis.extract_record(no_status_payload, "CVE-2099-10001")
    assert (
        analysis.build_report(no_status_rec, "CVE-2099-10001", 15)["decision"]
        == "insufficient_data"
    )

    no_v31_payload = _make_nvd_payload(vuln_status="Analyzed", include_metrics=False)
    no_v31_rec = analysis.extract_record(no_v31_payload, "CVE-2099-10001")
    assert (
        analysis.build_report(no_v31_rec, "CVE-2099-10001", 15)["decision"]
        == "insufficient_data"
    )


@pytest.mark.parametrize(
    "bad_score", [True, False, float("nan"), float("inf"), -0.1, 10.1, "9.8"]
)
def test_extract_record_rejects_invalid_base_score(bad_score: Any) -> None:
    """Перевірити, що bool, NaN, inf, числа поза [0, 10] та рядки викликають ValueError."""
    payload = _make_nvd_payload(base_score=bad_score)
    with pytest.raises(ValueError):
        analysis.extract_record(payload, "CVE-2099-10001")


def test_cli_exit_codes_0_1_2(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Перевірити коди завершення CLI: 0 (успіх), 1 (помилка даних/файлу), 2 (некоректний аргумент/варіант)."""
    assert student.VARIANT_NUMBER == 15

    sample_path = Path("labs/lab04/data/nvd_sample.json")
    rc_ok = main.main(["--cve", "CVE-2099-10001", "--input", str(sample_path)])
    captured_ok = capsys.readouterr()
    assert rc_ok == 0
    parsed_report = json.loads(captured_ok.out)
    assert parsed_report["decision"] == "other"
    assert parsed_report["variant"] == 15

    rc_bad_cve = main.main(["--cve", "BAD-ID"])
    _ = capsys.readouterr()
    assert rc_bad_cve == 2

    missing_file = tmp_path / "does_not_exist.json"
    rc_missing = main.main(["--cve", "CVE-2099-10001", "--input", str(missing_file)])
    _ = capsys.readouterr()
    assert rc_missing == 1
