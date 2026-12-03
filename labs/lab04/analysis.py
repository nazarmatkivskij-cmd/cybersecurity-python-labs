import math
from typing import Any

ALLOWED_ATTACK_VECTORS = {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}
ALLOWED_ATTACK_COMPLEXITIES = {"LOW", "HIGH"}
ALLOWED_PRIVILEGES_REQUIRED = {"NONE", "LOW", "HIGH"}
ALLOWED_USER_INTERACTIONS = {"NONE", "REQUIRED"}
ALLOWED_SCOPES = {"UNCHANGED", "CHANGED"}
ALLOWED_IMPACTS = {"NONE", "LOW", "HIGH"}

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def _is_valid_score(value: Any) -> bool:
    """Перевірити, чи є значення скінченним числом у діапазоні [0, 10] і не bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    numeric = float(value)
    return math.isfinite(numeric) and 0.0 <= numeric <= 10.0


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    """Перевірити, що присутнє значення є непорожнім рядком."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {field_name} має бути непорожнім рядком.")
    return value


def _validate_cvss_field_value(field_name: str, value: Any) -> str:
    """Перевірити значення поля cvssData за допустимими значеннями CVSS v3.1."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Некоректне значення поля {field_name}.")

    allowed_map: dict[str, set[str]] = {
        "attackVector": ALLOWED_ATTACK_VECTORS,
        "attackComplexity": ALLOWED_ATTACK_COMPLEXITIES,
        "privilegesRequired": ALLOWED_PRIVILEGES_REQUIRED,
        "userInteraction": ALLOWED_USER_INTERACTIONS,
        "scope": ALLOWED_SCOPES,
        "confidentialityImpact": ALLOWED_IMPACTS,
        "integrityImpact": ALLOWED_IMPACTS,
        "availabilityImpact": ALLOWED_IMPACTS,
    }
    allowed = allowed_map.get(field_name)
    if allowed is None or value not in allowed:
        raise ValueError(f"Недопустиме значення {value!r} для поля {field_name}.")
    return value


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    """Повернути перший непорожній опис англійською мовою або None."""
    if "descriptions" not in cve_obj:
        return None

    descriptions = cve_obj["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле descriptions має бути списком.")  # noqa: TRY004

    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути словником.")  # noqa: TRY004
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Поля lang і value у descriptions мають бути рядками.")  # noqa: TRY004
        if lang == "en" and value.strip():
            return value
    return None


def _select_cvss_metric(cve_obj: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати пріоритетну метрику CVSS v3.1 або повернути None, якщо оцінок немає."""
    if "metrics" not in cve_obj:
        return None

    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле metrics має бути словником.")  # noqa: TRY004

    if "cvssMetricV31" not in metrics:
        return None

    metric_list = metrics["cvssMetricV31"]
    if not isinstance(metric_list, list):
        raise ValueError("Поле cvssMetricV31 має бути списком.")  # noqa: TRY004

    if len(metric_list) == 0:
        return None

    for metric in metric_list:
        if not isinstance(metric, dict):
            raise ValueError("Елемент cvssMetricV31 має бути словником.")  # noqa: TRY004
        if metric.get("type") == "Primary":
            return metric

    first_metric = metric_list[0]
    if not isinstance(first_metric, dict):
        raise ValueError("Перший елемент cvssMetricV31 має бути словником.")  # noqa: TRY004
    return first_metric


def extract_record(payload: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None, якщо запис не знайдено."""
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD має бути словником.")  # noqa: TRY004
    if not isinstance(cve_id, str) or not cve_id.strip():
        raise ValueError("Ідентифікатор CVE має бути непорожнім рядком.")
    if "vulnerabilities" not in payload:
        raise ValueError("У відповіді відсутнє поле vulnerabilities.")

    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("Поле vulnerabilities має бути списком.")  # noqa: TRY004
    if len(vulnerabilities) not in (0, 1):
        raise ValueError("Поле vulnerabilities має містити 0 або 1 елемент.")

    if len(vulnerabilities) == 0:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict) or "cve" not in item:
        raise ValueError("Елемент vulnerabilities має містити об'єкт cve.")

    cve_obj = item["cve"]
    if not isinstance(cve_obj, dict):
        raise ValueError("Поле cve має бути словником.")  # noqa: TRY004

    actual_id = cve_obj.get("id")
    if not isinstance(actual_id, str) or actual_id != cve_id:
        raise ValueError("Ідентифікатор cve.id не збігається із запитаним cve_id.")

    if "vulnStatus" not in cve_obj:
        vuln_status: str | None = None
    else:
        vuln_status = _validate_non_empty_str(cve_obj["vulnStatus"], "vulnStatus")

    description = _extract_english_description(cve_obj)

    if vuln_status == "Rejected":
        return {
            "vuln_status": vuln_status,
            "description": description,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "cvss_data": None,
            "has_v31": False,
        }

    metric = _select_cvss_metric(cve_obj)
    if metric is None:
        return {
            "vuln_status": vuln_status,
            "description": description,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "cvss_data": None,
            "has_v31": False,
        }

    if "source" not in metric:
        score_source: str | None = None
    else:
        score_source = _validate_non_empty_str(metric["source"], "source")

    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("Поле cvssData має бути словником.")  # noqa: TRY004

    if "version" not in cvss_data:
        cvss_version: str | None = None
    else:
        cvss_version = _validate_non_empty_str(cvss_data["version"], "cvssData.version")
        if cvss_version != "3.1":
            raise ValueError("Очікується версія CVSS '3.1'.")

    if "vectorString" not in cvss_data:
        vector: str | None = None
    else:
        vector = _validate_non_empty_str(
            cvss_data["vectorString"], "cvssData.vectorString"
        )

    if "baseScore" not in cvss_data or not _is_valid_score(cvss_data["baseScore"]):
        raise ValueError(
            "Поле baseScore має бути скінченним числом від 0 до 10 (не bool)."
        )
    score = float(cvss_data["baseScore"])

    return {
        "vuln_status": vuln_status,
        "description": description,
        "cvss_version": cvss_version,
        "score": score,
        "score_source": score_source,
        "vector": vector,
        "cvss_data": cvss_data,
        "has_v31": True,
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Побудувати звіт за внутрішнім записом та правилом заданого варіанта."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Некоректний номер варіанта.")
    if not isinstance(cve_id, str) or not cve_id.strip():
        raise ValueError("Ідентифікатор CVE має бути непорожнім рядком.")

    rule_cfg = VARIANT_RULES[variant]
    rule = {
        "threshold": rule_cfg["threshold"],
        "field": rule_cfg["field"],
        "expected": rule_cfg["expected"],
    }
    target_field: str = rule_cfg["field"]
    threshold: float = rule_cfg["threshold"]
    expected: str = rule_cfg["expected"]

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "not_found",
        }

    if not isinstance(record, dict):
        raise ValueError("Внутрішній запис має бути словником або None.")  # noqa: TRY004

    vuln_status = record.get("vuln_status")
    description = record.get("description")

    if vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "rejected",
        }

    if vuln_status is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "insufficient_data",
        }

    has_v31 = bool(record.get("has_v31"))
    if not has_v31:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "insufficient_data",
        }

    cvss_data = record.get("cvss_data")
    if not isinstance(cvss_data, dict):
        raise ValueError("Відсутній словник cvss_data у записі з метрикою CVSS v3.1.")  # noqa: TRY004

    if target_field not in cvss_data:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": record.get("cvss_version"),
            "score": record.get("score"),
            "score_source": record.get("score_source"),
            "vector": record.get("vector"),
            "rule": rule,
            "observed": None,
            "decision": "insufficient_data",
        }

    observed = _validate_cvss_field_value(target_field, cvss_data[target_field])
    score = record.get("score")
    if not _is_valid_score(score):
        raise ValueError("Некоректне значення score у записі.")
    numeric_score = float(score)

    decision = (
        "review" if (numeric_score >= threshold and observed == expected) else "other"
    )

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": record.get("cvss_version"),
        "score": numeric_score,
        "score_source": record.get("score_source"),
        "vector": record.get("vector"),
        "rule": rule,
        "observed": observed,
        "decision": decision,
    }
