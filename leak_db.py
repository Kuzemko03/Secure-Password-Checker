"""
Проверка пароля в локальном списке самых популярных утёкших (около 100 000).
Читаем файл единожды и кешируем в памяти.
"""

from functools import lru_cache
from hashlib import sha1
from pathlib import Path

_LEAK_FILE = Path(__file__).parent / "data" / "leaked_passwords.txt"


@lru_cache(maxsize=1)
def _load_set() -> set[str]:
    try:
        with _LEAK_FILE.open(encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def is_leaked(password: str) -> bool:
    """True, если пароль (или его SHA‑1) найден в списке."""
    cand = {password.lower(), sha1(password.encode()).hexdigest()}
    return bool(cand & _load_set())
