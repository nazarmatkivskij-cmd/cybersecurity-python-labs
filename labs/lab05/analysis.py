from __future__ import annotations

import math
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
# Порожній рядок і типові текстові заглушки вважаємо пропуском y, а не помилкою
MISSING_Y_TOKENS = {"", "na", "n/a", "null", "none"}
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
GROUP_SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class AnalysisError(ValueError):
    pass


def _is_valid_date_yyyy_mm_dd(value: str) -> bool:
    # Строга перевірка формату YYYY-MM-DD і реальності дати (напр. 2026-02-30 відсіється)
    if len(value) != 10 or value[4] != "-" or value[7] != "-":
        return False
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return False
    return parsed.isoformat() == value


def _parse_non_negative_float(raw_text: str) -> float | None:
    cleaned = raw_text.strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        number = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(number) or number < 0.0:
        return None
    return number


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    raw_count = len(raw_df)
    if raw_df.empty:
        empty_clean = pd.DataFrame(columns=RAW_COLUMNS)
        empty_rejected = pd.DataFrame(columns=REJECTED_COLUMNS)
        quality = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return empty_clean, empty_rejected, quality

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for row in raw_df.itertuples(index=False):
        source_file = str(getattr(row, "source_file", "") or "").strip()
        card_index = getattr(row, "card_index", "")
        record_id = str(getattr(row, "record_id", "") or "").strip()
        observed_at = str(getattr(row, "observed_at", "") or "").strip()
        group = str(getattr(row, "group", "") or "").strip()
        x_raw = str(getattr(row, "x", "") or "")
        y_raw = str(getattr(row, "y", "") or "")

        raw_entry = {
            "source_file": source_file,
            "card_index": card_index,
            "record_id": record_id,
            "observed_at": observed_at,
            "group": group,
            "x": x_raw,
            "y": y_raw,
        }

        # Порядок перевірок визначає першу причину відхилення в reason
        if not record_id:
            rejected_rows.append({**raw_entry, "reason": "missing_record_id"})
            continue

        if not _is_valid_date_yyyy_mm_dd(observed_at):
            rejected_rows.append({**raw_entry, "reason": "invalid_observed_at"})
            continue

        if group not in ALLOWED_GROUPS:
            rejected_rows.append({**raw_entry, "reason": "invalid_group"})
            continue

        x_val = _parse_non_negative_float(x_raw)
        if x_val is None:
            rejected_rows.append({**raw_entry, "reason": "invalid_x"})
            continue

        y_stripped = y_raw.strip()
        if y_stripped.lower() in MISSING_Y_TOKENS:
            y_val: float | None = None
        else:
            parsed_y = _parse_non_negative_float(y_stripped)
            if parsed_y is None:
                rejected_rows.append({**raw_entry, "reason": "invalid_y"})
                continue
            y_val = parsed_y

        valid_rows.append(
            {
                "source_file": source_file,
                "card_index": int(card_index),
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": float(x_val),
                "y": y_val,
            }
        )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)
    rejected_count = len(rejected_df)

    if not valid_rows:
        clean_df = pd.DataFrame(columns=RAW_COLUMNS)
        duplicate_count = 0
        clean_count = 0
        missing_y_count = 0
    else:
        valid_df = pd.DataFrame(valid_rows)
        before_dedup = len(valid_df)
        # Залишаємо першу появу record_id, повторні пізніші записи прибираємо
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"], keep="first"
        ).reset_index(drop=True)
        clean_df["x"] = pd.to_numeric(clean_df["x"], errors="raise").astype(float)
        clean_df["y"] = pd.to_numeric(clean_df["y"], errors="raise").astype(float)
        duplicate_count = before_dedup - len(clean_df)
        clean_count = len(clean_df)
        missing_y_count = int(clean_df["y"].isna().sum())

    # Перевіряємо, що жоден рядок не загубився між етапами
    if raw_count != rejected_count + duplicate_count + clean_count:
        raise AnalysisError(
            f"Count mismatch: {raw_count} != {rejected_count} + {duplicate_count} + {clean_count}"
        )

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    if clean_df.empty:
        return pd.DataFrame(columns=GROUP_SUMMARY_COLUMNS)

    summary_rows: list[dict[str, Any]] = []
    for group_name in sorted(clean_df["group"].unique()):
        sub = clean_df[clean_df["group"] == group_name]
        rows_count = len(sub)
        known_series = sub["y"].dropna()
        known_y = len(known_series)
        missing_y = int(sub["y"].isna().sum())

        if known_y == 0:
            mean_y: float | None = None
            median_y: float | None = None
            above_count = 0
        else:
            known_arr = known_series.to_numpy(dtype=float)
            mean_val = float(np.mean(known_arr))
            median_val = float(np.median(known_arr))
            if not (math.isfinite(mean_val) and math.isfinite(median_val)):
                raise AnalysisError(f"Non-finite group summary for {group_name}")
            mean_y = mean_val
            median_y = median_val
            # Поріг входить у вибірку (>= threshold)
            above_count = int(np.sum(known_arr >= threshold))

        summary_rows.append(
            {
                "group": str(group_name),
                "rows": rows_count,
                "known_y": known_y,
                "missing_y": missing_y,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    return pd.DataFrame(summary_rows, columns=GROUP_SUMMARY_COLUMNS)


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    known_series = (
        clean_df["y"].dropna() if not clean_df.empty else pd.Series(dtype=float)
    )
    if known_series.empty:
        return {"mean_y": None, "std_y": None}

    values = known_series.to_numpy(dtype=float)
    if not np.all(np.isfinite(values)):
        raise AnalysisError("Non-finite y values")

    mean_y = float(np.mean(values))
    # ddof=0 за вимогою методички (незміщений дільник N)
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise AnalysisError("Non-finite numpy summary")

    return {"mean_y": mean_y, "std_y": std_y}


def _pearson_for_frame(df: pd.DataFrame) -> dict[str, Any]:
    if df.empty:
        return {"pairs": 0, "r": None, "status": "insufficient_data"}

    # Беремо лише рядки, де відомі обидва показники
    pairs_df = df[["x", "y"]].dropna()
    pairs_count = len(pairs_df)
    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = pairs_df["x"].to_numpy(dtype=float)
    y_arr = pairs_df["y"].to_numpy(dtype=float)

    # При константному x або y кореляція Пірсона не визначена (напр. group-4)
    if np.std(x_arr, ddof=0) == 0.0 or np.std(y_arr, ddof=0) == 0.0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    res = stats.pearsonr(x_arr, y_arr)
    r_val = float(res.statistic)
    if not math.isfinite(r_val):
        raise AnalysisError("Non-finite Pearson correlation")

    return {"pairs": pairs_count, "r": r_val, "status": "ok"}


def compute_correlations(clean_df: pd.DataFrame) -> dict[str, Any]:
    overall = _pearson_for_frame(clean_df)
    by_group: dict[str, Any] = {}
    if not clean_df.empty:
        for group_name in sorted(clean_df["group"].unique()):
            by_group[str(group_name)] = _pearson_for_frame(
                clean_df[clean_df["group"] == group_name]
            )
    return {"overall": overall, "by_group": by_group}


def analyze_dataset(
    raw_df: pd.DataFrame,
    variant_number: int,
    threshold: float,
) -> dict[str, Any]:
    clean_df, rejected_df, quality = clean_records(raw_df)
    if clean_df.empty:
        raise AnalysisError("No clean rows remaining")

    group_summary_df = build_group_summary(clean_df, threshold=threshold)
    numpy_summary = compute_numpy_summary(clean_df)
    correlation = compute_correlations(clean_df)

    summary = {
        "variant": int(variant_number),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": correlation,
    }
    return {
        "clean_df": clean_df,
        "rejected_df": rejected_df,
        "group_summary_df": group_summary_df,
        "summary": summary,
    }
