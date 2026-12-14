from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from labs.lab05.analysis import analyze_dataset
from labs.lab05.main import main as cli_main
from labs.lab05.parsing import parse_page


def test_parse_page_container_and_outside_elements() -> None:
    # Перевіряємо, що aside ігнорується, а картка з main#measurements береться
    html = """
    <html>
      <body>
        <aside><span class="y">999999</span></aside>
        <main id="measurements">
          <article class="measurement" data-id="T-001">
            <time datetime="2026-10-19">2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 12,5 </span>
            <span class="y"> 550,0 </span>
          </article>
        </main>
      </body>
    </html>
    """
    rows = parse_page(html, "page_1.html")
    assert len(rows) == 1
    assert rows[0] == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "T-001",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "12,5",
        "y": "550,0",
    }


def test_cleaning_comma_missing_y_and_invalid_y() -> None:
    # R-1 має кому, R-2 порожній y (лишається), R-3 нечисловий y (відхиляється)
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "R-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10,5",
                "y": "500,25",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "R-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "20",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "R-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "30",
                "y": "abc",
            },
        ]
    )

    result = analyze_dataset(raw_df, variant_number=15, threshold=500.0)
    quality = result["summary"]["quality"]
    assert quality["raw_count"] == 3
    assert quality["rejected_count"] == 1
    assert quality["duplicate_count"] == 0
    assert quality["clean_count"] == 2
    assert quality["missing_y_count"] == 1
    assert result["clean_df"]["x"].tolist() == pytest.approx([10.5, 20.0])
    assert result["rejected_df"]["record_id"].tolist() == ["R-3"]


def test_duplicate_record_id_keeps_first() -> None:
    # При однаковому record_id має лишитись запис із page_1.html
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-19",
                "group": "group-2",
                "x": "10",
                "y": "600",
            },
            {
                "source_file": "page_2.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "99",
                "y": "900",
            },
        ]
    )

    result = analyze_dataset(raw_df, variant_number=15, threshold=500.0)
    quality = result["summary"]["quality"]
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 1
    assert result["clean_df"].iloc[0]["source_file"] == "page_1.html"
    assert result["clean_df"].iloc[0]["x"] == pytest.approx(10.0)


def test_sample_case_from_spec() -> None:
    # Контрольний приклад з методички: пропуск у y не рахується за 0, пар лише 2
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "S-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "S-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "S-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )

    result = analyze_dataset(raw_df, variant_number=1, threshold=30.0)
    summary = result["summary"]
    group_row = result["group_summary_df"].iloc[0]

    assert group_row["rows"] == 3
    assert group_row["known_y"] == 2
    assert group_row["missing_y"] == 1
    assert group_row["mean_y"] == pytest.approx(20.0)
    assert group_row["median_y"] == pytest.approx(20.0)
    assert group_row["above_count"] == 1

    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert summary["correlation"]["by_group"]["group-1"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_correlation() -> None:
    # Зростання x при спаданні y дає кореляцію близько -1
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "N-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "3",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "N-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "2",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "N-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "1",
            },
        ]
    )

    result = analyze_dataset(raw_df, variant_number=15, threshold=500.0)
    overall = result["summary"]["correlation"]["overall"]
    assert overall["pairs"] == 3
    assert overall["status"] == "ok"
    assert overall["r"] == pytest.approx(-1.0)


def test_variant_15_full_run(tmp_path: Path) -> None:
    # Повний прогін CLI у тимчасовій папці, щоб не засмічувати репозиторій
    input_dir = Path("labs/lab05/data/variant_15")
    output_dir = tmp_path / "run_01"

    code = cli_main(["--input-dir", str(input_dir), "--output-dir", str(output_dir)])
    assert code == 0

    for filename in ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json"):
        assert (output_dir / filename).is_file()
