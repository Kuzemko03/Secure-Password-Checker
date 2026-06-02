# -*- coding: utf-8 -*-
"""
Проверка пароля по локальному дампу русскоязычных утечек.

Архитектурно модуль повторяет leak_db.py, но обращается к
отдельному файлу data/ru_leaks.txt, содержащему характерные
для русского сегмента образцы: имена и фамилии с цифрами,
русские слова, набранные в латинской раскладке, типовые
комбинации "год+имя" и т. п. Выделение отдельного файла
позволяет независимо обновлять две источниковые базы и
получать раздельную статистику по англоязычному и
русскоязычному корпусам.
"""

from functools import lru_cache
from hashlib import sha1
from pathlib import Path

_FILE = Path(__file__).parent / "data" / "ru_leaks.txt"


@lru_cache(maxsize=1)
def _load_set() -> set:
    try:
        with _FILE.open(encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def is_ru_leaked(password: str) -> bool:
    """True, если пароль или его SHA-1-отпечаток содержится
    в файле русских утечек."""
    cand = {password.lower(), sha1(password.encode()).hexdigest()}
    return bool(cand & _load_set())
