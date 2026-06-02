# -*- coding: utf-8 -*-
"""
Обратная проекция английской клавиатурной раскладки на русскую (ЙЦУКЕН).

Цель — выявлять случаи, когда пользователь набирает русское слово,
не переключив раскладку: например, последовательность "ghbdtn" на
клавиатуре, размеченной под русский, даёт "привет". Подобный
"скрытый" пароль zxcvbn принимает за случайный набор букв, тогда
как для атакующего он легко вскрывается обратной проекцией.

Логика модуля:
  - подстрока пароля длиной не менее четырёх символов транслируется
    в кириллицу по таблице EN_TO_RU;
  - результат проверяется в локальном словаре русских слов и имён;
  - найденные совпадения возвращаются как список (отображается
    в блоке "Паттерны" интерфейса).
"""

from functools import lru_cache
from pathlib import Path

EN_TO_RU = {
    "q": "й", "w": "ц", "e": "у", "r": "к", "t": "е", "y": "н",
    "u": "г", "i": "ш", "o": "щ", "p": "з", "[": "х", "]": "ъ",
    "a": "ф", "s": "ы", "d": "в", "f": "а", "g": "п", "h": "р",
    "j": "о", "k": "л", "l": "д", ";": "ж", "'": "э",
    "z": "я", "x": "ч", "c": "с", "v": "м", "b": "и", "n": "т",
    "m": "ь", ",": "б", ".": "ю", "/": ".",
    "`": "ё",
}

_DATA_DIR = Path(__file__).parent / "data"


def en_to_ru(text: str) -> str:
    """Посимвольная замена латинских символов их кириллическими
    соответствиями в раскладке ЙЦУКЕН."""
    return "".join(EN_TO_RU.get(ch, ch) for ch in text.lower())


@lru_cache(maxsize=1)
def _load_words() -> set:
    """Загружает русский частотный словарь (одно слово на строку)."""
    fp = _DATA_DIR / "ru_words.txt"
    try:
        with fp.open(encoding="utf-8") as f:
            return {w.strip().lower() for w in f if len(w.strip()) >= 3}
    except FileNotFoundError:
        return set()


@lru_cache(maxsize=1)
def _load_names() -> set:
    """Загружает перечень распространённых русских имён."""
    fp = _DATA_DIR / "ru_names.txt"
    try:
        with fp.open(encoding="utf-8") as f:
            return {w.strip().lower() for w in f if len(w.strip()) >= 3}
    except FileNotFoundError:
        return set()


def find_layout_words(pwd: str, min_len: int = 4) -> list:
    """Ищет в строке пароля подстроки, которые после обратной
    проекции с латиницы на кириллицу совпадают со словарным
    русским словом или именем.

    Алгоритм: жадный — берётся самая длинная подходящая
    подстрока. Возвращается список уникальных совпадений
    (без повторов и без перекрытий).
    """
    words = _load_words()
    names = _load_names()
    targets = words | names
    if not targets:
        return []

    s = pwd.lower()
    n = len(s)
    found = []
    occupied = [False] * n

    for length in range(min(n, 16), min_len - 1, -1):
        for i in range(0, n - length + 1):
            if any(occupied[i:i + length]):
                continue
            chunk = s[i:i + length]
            if not all(ch in EN_TO_RU for ch in chunk):
                continue
            cyr = en_to_ru(chunk)
            if cyr in targets and cyr not in found:
                found.append(cyr)
                for k in range(i, i + length):
                    occupied[k] = True
    return found
