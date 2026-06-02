"""
Комбинированный аудит пароля:
  • Shannon‑энтропия
  • zxcvbn‑score (0…4)
  • детектирование простых паттернов
  • проверка по русским словарям через инверсию раскладки и
    транслита, поиск PII-вхождений, сверка с дампом
    русскоязычных утечек (расширение, добавленное в рамках
    адаптации алгоритма PII-PSM под русскоязычный сегмент).
"""

import math
import re
from collections import Counter
from typing import List

from zxcvbn import zxcvbn

# Импорт модулей русского контекста защищён try/except: если
# при автономном запуске тестов словарные файлы недоступны,
# базовая функциональность audit() сохраняется.
try:
    from ru_layout import find_layout_words
    from ru_translit import find_translit_words
    from ru_leaks import is_ru_leaked
    from pii_checker import check_pii
    _RU_OK = True
except Exception:
    def find_layout_words(_p, **_kw): return []
    def find_translit_words(_p, **_kw): return []
    def is_ru_leaked(_p): return False
    def check_pii(_p, _profile): return []
    _RU_OK = False

_COMMON_PATTERNS = (
    "1234", "qwerty", "password", "admin",
    "letmein", "iloveyou", "welcome",
)


def shannon_entropy(text: str) -> float:
    """Классическая информационная энтропия (бит)."""
    if not text:
        return 0.0
    freq = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in freq.values())


def detect_patterns(pwd: str) -> List[str]:
    """Поиск повторов, последовательностей и популярных слов."""
    patt = []

    # <= 3 одинаковых символа подряд
    if re.search(r"(.)\1{2,}", pwd):
        patt.append("repeat")

    # последовательности a…z или 0…9 длиной &ge; 3
    if re.search(r"(abc|bcd|cde|012|123|234|345|456|567|678|789)", pwd.lower()):
        patt.append("sequence")

    # частые слова
    for token in _COMMON_PATTERNS:
        if token in pwd.lower():
            patt.append(token)

    return patt


def audit(password: str, profile: dict | None = None) -> dict:
    """Возвращает словарь метрик + сырой вывод zxcvbn.

    Дополнительные ключи (расширение PII-PSM под русскоязычный
    сегмент):
      ru_keyboard — список русских слов, обнаруженных в пароле
                    через инверсию раскладки QWERTY → ЙЦУКЕН;
      translit    — список русских слов, обнаруженных через
                    обратный транслит;
      ru_leaked   — bool, попадание пароля в локальный дамп
                    русскоязычных утечек;
      pii         — список найденных вхождений личных данных,
                    переданных в аргументе profile.

    Если profile = None, поле pii остаётся пустым; при таком
    режиме поведение audit() полностью совместимо с прежним
    форматом, использовавшимся до расширения функционала.
    """
    zx = zxcvbn(password)
    result = {
        "length": len(password),
        "entropy": shannon_entropy(password),
        "patterns": detect_patterns(password),
        "z_score": zx["score"],
        "zx_raw": zx,
        "ru_keyboard": find_layout_words(password) if password else [],
        "translit": find_translit_words(password) if password else [],
        "ru_leaked": is_ru_leaked(password) if password else False,
        "pii": check_pii(password, profile) if (password and profile) else [],
    }

    # Сводный признак: слабость по русскому контексту. Используется
    # в gpt_advice и в bench_zxcvbn.py для подсчёта расхождений.
    result["ru_weak"] = bool(
        result["ru_keyboard"] or result["translit"]
        or result["ru_leaked"] or result["pii"]
    )
    return result
