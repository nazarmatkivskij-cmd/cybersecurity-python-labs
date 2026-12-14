from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from labs.lab05.analysis import RAW_COLUMNS, AnalysisError, analyze_dataset
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

VARIANT_THRESHOLDS: dict[int, float] = {
    1: 1000.0,
    2: 20000.0,
    3: 500.0,
    4: 5000.0,
    5: 50.0,
    6: 20000.0,
    7: 24.0,
    8: 500.0,
    9: 15.0,
    10: 20.0,
    11: 50.0,
    12: 35.0,
    13: 400.0,
    14: 30.0,
    15: 500.0,
}

# Пайплайн читає обидві сторінки у фіксованому порядку
INPUT_FILES = ("page_1.html", "page_2.html")


class CliError(Exception):
    def __init__(self, message: str, path: Path | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.path = path


def get_variant_config(variant_number: int = VARIANT_NUMBER) -> tuple[int, float]:
    if variant_number not in VARIANT_THRESHOLDS:
        raise CliError(f"Unsupported variant number: {variant_number}")
    return int(variant_number), VARIANT_THRESHOLDS[variant_number]


def _read_html_file(file_path: Path) -> str:
    if not file_path.exists() or not file_path.is_file():
        raise CliError("Input file not found", file_path)
    try:
        return file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise CliError("Invalid UTF-8 encoding", file_path) from exc
    except OSError as exc:
        raise CliError("Failed to read input file", file_path) from exc


def _prepare_output_dir(output_dir: Path) -> None:
    # Не перезаписуємо непорожню папку, щоб випадково не затерти старий запуск
    if output_dir.exists():
        if not output_dir.is_dir():
            raise CliError("Output path is not a directory", output_dir)
        if any(output_dir.iterdir()):
            raise CliError("Output directory is not empty", output_dir)
    else:
        try:
            output_dir.mkdir(parents=True, exist_ok=False)
        except OSError as exc:
            raise CliError("Failed to create output directory", output_dir) from exc


def _write_outputs(output_dir: Path, result: dict[str, Any]) -> None:
    clean_path = output_dir / "clean.csv"
    rejected_path = output_dir / "rejected.csv"
    summary_csv_path = output_dir / "group_summary.csv"
    summary_json_path = output_dir / "summary.json"

    try:
        # allow_nan=False гарантує, що в JSON не проскочать NaN/Infinity
        serialized_json = json.dumps(
            result["summary"],
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        result["clean_df"].to_csv(clean_path, index=False, encoding="utf-8")
        result["rejected_df"].to_csv(rejected_path, index=False, encoding="utf-8")
        result["group_summary_df"].to_csv(
            summary_csv_path, index=False, encoding="utf-8"
        )
        summary_json_path.write_text(serialized_json + "\n", encoding="utf-8")
    except (OSError, TypeError, ValueError) as exc:
        raise CliError(
            f"Incomplete output due to write error: {exc}",
            output_dir,
        ) from exc


def run_pipeline(
    input_dir: Path,
    output_dir: Path,
    variant_number: int = VARIANT_NUMBER,
) -> dict[str, Any]:
    variant_id, threshold = get_variant_config(variant_number)

    if not input_dir.exists() or not input_dir.is_dir():
        raise CliError("Input directory not found", input_dir)

    all_records: list[dict[str, Any]] = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        html_content = _read_html_file(file_path)
        try:
            parsed = parse_page(html_content, filename)
        except PageStructureError as exc:
            raise CliError(str(exc), file_path) from exc
        all_records.extend(parsed)

    raw_df = pd.DataFrame(all_records, columns=RAW_COLUMNS)

    # Рахуємо все до створення/запису вихідних файлів, щоб при помилці не лишалось сміття
    try:
        analysis_result = analyze_dataset(
            raw_df=raw_df,
            variant_number=variant_id,
            threshold=threshold,
        )
    except AnalysisError as exc:
        raise CliError(str(exc), input_dir) from exc

    _prepare_output_dir(output_dir)
    _write_outputs(output_dir, analysis_result)
    return analysis_result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="labs.lab05.main")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    # Для CLI повертаємо читабельне повідомлення в stderr і код 1 замість сирого traceback
    try:
        run_pipeline(input_dir=args.input_dir, output_dir=args.output_dir)
    except CliError as exc:
        location = f" ({exc.path})" if exc.path is not None else ""
        print(f"Error{location}: {exc.message}", file=sys.stderr)
        return 1

    print(f"Completed successfully: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
