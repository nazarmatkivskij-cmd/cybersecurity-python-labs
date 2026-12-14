from __future__ import annotations

from typing import Any

from bs4 import BeautifulSoup


class PageStructureError(ValueError):
    pass


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    soup = BeautifulSoup(html, "html.parser")

    # Шукаємо лише основний контейнер, щоб не зачепити сторонні блоки типу aside
    container = soup.select_one("main#measurements")
    if container is None:
        raise PageStructureError(f"Missing main#measurements in {source_file}")

    cards = container.select("article.measurement")
    if not cards:
        raise PageStructureError(f"Missing article.measurement in {source_file}")

    records: list[dict[str, Any]] = []
    # card_index рахуємо від 1 у порядку карток на сторінці
    for card_index, card in enumerate(cards, start=1):
        time_el = card.select_one("time")
        group_el = card.select_one(".group")
        x_el = card.select_one(".x")
        y_el = card.select_one(".y")

        raw_id = card.get("data-id")
        record_id = raw_id.strip() if isinstance(raw_id, str) else ""

        # Дата береться з datetime, а не з видимого тексту
        raw_dt = time_el.get("datetime") if time_el is not None else None
        observed_at = raw_dt.strip() if isinstance(raw_dt, str) else ""

        # Числові рядки поки залишаємо як текст — валідація і конвертація далі в analysis.py
        group = group_el.get_text(" ", strip=True) if group_el is not None else ""
        x_text = x_el.get_text(" ", strip=True) if x_el is not None else ""
        y_text = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_text,
                "y": y_text,
            }
        )

    return records
