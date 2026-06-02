# -*- coding: utf-8 -*-
"""
Обратный транслит латиницы в кириллицу.

Назначение модуля — выявить случаи, когда русское слово или имя
записано пользователем латинскими символами (Marina, Sergey,
LyubovMoya). Такой пароль выглядит для англоязычной эвристики
обыкновенной латинской строкой, но в практике подбора по
русскоязычным дампам он восстанавливается за считанные попытки.

Применённая таблица сочетает упрощённую схему транслитерации
с учётом частотных русских буквосочетаний. Полная обратимость
не требуется: задача модуля — обнаружить совпадение со словарём,
а не воспроизвести оригинальное написание побуквенно.
"""

import re
from functools import lru_cache
from pathlib import Path

# Порядок важен: многобуквенные сочетания идут раньше односимвольных,
# иначе "sh" будет разрезано на "s" + "h" до того, как сработает "ш".
TRANSLIT_RULES = [
    ("shch", "щ"), ("sch", "щ"),
    ("zh", "ж"), ("kh", "х"), ("ch", "ч"), ("sh", "ш"),
    ("ts", "ц"), ("ya", "я"), ("yu", "ю"), ("yo", "ё"),
    ("ie", "ие"), ("iy", "ий"), ("ay", "ай"), ("ey", "ей"),
    ("oy", "ой"), ("uy", "уй"),
    ("a", "а"), ("b", "б"), ("v", "в"), ("g", "г"), ("d", "д"),
    ("e", "е"), ("z", "з"), ("i", "и"), ("j", "й"), ("y", "й"),
    ("k", "к"), ("l", "л"), ("m", "м"), ("n", "н"),
    ("o", "о"), ("p", "п"), ("r", "р"), ("s", "с"),
    ("t", "т"), ("u", "у"), ("f", "ф"), ("h", "х"),
    ("c", "к"), ("w", "в"), ("x", "кс"),
]

_DATA_DIR = Path(__file__).parent / "data"


def translit_to_ru(s: str) -> str:
    """Применяет правила транслита по принципу самого длинного
    подходящего префикса. На вход — латинская строка, на выход —
    кириллический эквивалент."""
    s = s.lower()
    out = []
    i = 0
    rules = sorted(TRANSLIT_RULES, key=lambda r: -len(r[0]))
    while i < len(s):
        matched = False
        for lat, cyr in rules:
            if s.startswith(lat, i):
                out.append(cyr)
                i += len(lat)
                matched = True
                break
        if not matched:
            out.append(s[i])
            i += 1
    return "".join(out)


@lru_cache(maxsize=1)
def _load_words() -> set:
    fp = _DATA_DIR / "ru_words.txt"
    try:
        with fp.open(encoding="utf-8") as f:
            return {w.strip().lower() for w in f if len(w.strip()) >= 3}
    except FileNotFoundError:
        return set()


@lru_cache(maxsize=1)
def _load_names() -> set:
    fp = _DATA_DIR / "ru_names.txt"
    try:
        with fp.open(encoding="utf-8") as f:
            return {w.strip().lower() for w in f if len(w.strip()) >= 3}
    except FileNotFoundError:
        return set()


def find_translit_words(pwd: str, min_len: int = 4) -> list:
    """Извлекает из пароля латинские фрагменты длиной не короче
    min_len, прогоняет их через обратный транслит и проверяет
    результат в словарях. Возвращает список найденных русских
    эквивалентов без повторов."""
    words = _load_words()
    names = _load_names()
    targets = words | names
    if not targets:
        return []

    found = []
    seen = set()
    for chunk in re.findall(r"[a-z]{%d,}" % min_len, pwd.lower()):
        cyr = translit_to_ru(chunk)
        if cyr in targets and cyr not in seen:
            found.append(cyr)
            seen.add(cyr)
        # дополнительно: проверка усечённой формы (имя без окончания)
        for k in range(len(cyr), min_len - 1, -1):
            stub = cyr[:k]
            if stub in targets and stub not in seen and len(stub) >= 4:
                found.append(stub)
                seen.add(stub)
                break
    return found
