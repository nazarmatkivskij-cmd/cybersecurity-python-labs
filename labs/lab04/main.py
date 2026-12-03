import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared import student

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def validate_cve_id(cve_id: str) -> str:
    """Перевірити повний збіг ідентифікатора CVE із шаблоном."""
    if not isinstance(cve_id, str) or CVE_PATTERN.fullmatch(cve_id) is None:
        raise ValueError("Некоректний формат --cve. Очікується CVE-YYYY-NNNN+.")
    return cve_id


def validate_variant(variant: Any) -> int:
    """Перевірити номер варіанта з shared.student.VARIANT_NUMBER."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not (1 <= variant <= 15)
    ):
        raise ValueError(
            "Некоректний VARIANT_NUMBER у shared.student (очікується int 1..15)."
        )
    return variant


def load_response(path: str | Path) -> dict[str, Any]:
    """Прочитати та розпарсити UTF-8 JSON-файл локальної відповіді NVD."""
    file_path = Path(path)
    try:
        content = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(
            f"Помилка читання файла {file_path}: {exc.strerror or exc}", file=sys.stderr
        )
        raise RuntimeError("Failed to read local JSON file") from exc

    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        print(f"Некоректний JSON у файлі {file_path}: {exc.msg}", file=sys.stderr)
        raise RuntimeError("Invalid local JSON") from exc

    if not isinstance(data, dict):
        print(f"Некоректна структура кореня JSON у файлі {file_path}.", file=sys.stderr)
        raise RuntimeError("Invalid root type in local JSON")  # noqa: TRY004

    return data


def _build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Отримання запису CVE з NVD або локального JSON і формування звіту.",
    )
    parser.add_argument(
        "--cve", required=True, help="Ідентифікатор CVE, наприклад CVE-2099-10001"
    )
    parser.add_argument(
        "--input", dest="input_path", default=None, help="Шлях до локального JSON-файлу"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Точка входу консольної утиліти. Повертає код завершення 0, 1 або 2."""
    try:
        variant = validate_variant(student.VARIANT_NUMBER)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        cve_id = validate_cve_id(args.cve)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    try:
        if args.input_path is not None:
            payload = load_response(args.input_path)
        else:
            payload = api_client.fetch_response(cve_id)

        record = analysis.extract_record(payload, cve_id)
    except RuntimeError:
        return 1
    except ValueError as exc:
        print(f"Помилка перевірки або аналізу даних: {exc}", file=sys.stderr)
        return 1

    try:
        variant = validate_variant(variant)
        report = analysis.build_report(record, cve_id, variant)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
