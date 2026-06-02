# -*- coding: utf-8 -*-
"""
Проверка пароля по личным данным владельца (PII — Personally
Identifiable Information).

Идея позаимствована из работы Wang и др. "PII-PSM: A Targeted
Password Strength Meter Based on User Personal Information"
(2023). Авторы исходят из того, что среднестатистический
пользователь при выборе пароля опирается на собственные имя,
дату рождения и номер телефона, а злоумышленник, имеющий доступ
к утечкам с одного из сервисов, легко получает эти атрибуты
и подставляет их в первые попытки подбора (модель TarGuess
Wang и др., 2016).

Расширения по сравнению с оригинальной PII-PSM:
  - учёт обратной раскладки клавиатуры (вариант имени, набранный
    латиницей на русскоязычной клавиатуре);
  - учёт обратного транслита для имени;
  - учёт типовых leet-подстановок (a→@, o→0, i→1 и т. д.).

На вход функция получает строку пароля и словарь профиля:
  {
    'first_name': 'Марина',
    'birth_year': 1985,
    'phone_tail': '6789',
  }
Любое поле может быть None или отсутствовать.
"""

from typing import Iterable

try:
    from ru_translit import translit_to_ru
    from ru_layout import en_to_ru, EN_TO_RU
except ImportError:
    translit_to_ru = lambda s: s
    en_to_ru = lambda s: s
    EN_TO_RU = {}


_LEET = {
    "a": ("a", "@", "4"),
    "o": ("o", "0"),
    "i": ("i", "1", "!"),
    "e": ("e", "3"),
    "s": ("s", "$", "5"),
    "t": ("t", "7"),
    "g": ("g", "9"),
    "l": ("l", "1"),
    "z": ("z", "2"),
    "а": ("а", "@", "4"),
    "о": ("о", "0"),
    "е": ("е", "3"),
}


def _leet_variants(s: str, max_variants: int = 32) -> set:
    """Порождает ограниченный набор leet-замен. Чтобы не
    взрывать комбинаторику на длинных строках, после достижения
    max_variants новые варианты не добавляются."""
    s = s.lower()
    variants = {s}
    for ch, repls in _LEET.items():
        if ch not in s:
            continue
        new_batch = set()
        for v in variants:
            for r in repls:
                new_batch.add(v.replace(ch, r))
                if len(variants) + len(new_batch) >= max_variants:
                    break
        variants |= new_batch
        if len(variants) >= max_variants:
            break
    return variants


def _name_aliases(name: str) -> Iterable[str]:
    """Возвращает набор представлений имени, по которым ищется
    вхождение в пароль: само имя в нижнем регистре, его транслит,
    его латинская проекция на ЙЦУКЕН и leet-варианты основной формы."""
    name = name.strip().lower()
    if not name:
        return []

    aliases = set()
    aliases.add(name)

    # Если имя записано кириллицей — спроецировать в латиницу
    # двумя способами: через раскладку и через типовой транслит.
    if any("а" <= ch <= "я" or ch == "ё" for ch in name):
        # Проекция кириллицы в латиницу через инвертированную
        # таблицу раскладки.
        ru_to_en = {v: k for k, v in EN_TO_RU.items()}
        latin_layout = "".join(ru_to_en.get(ch, ch) for ch in name)
        aliases.add(latin_layout)

        # Грубый прямой транслит для частых имён.
        translit_map = {
            "а": "a", "б": "b", "в": "v", "г": "g", "д": "d",
            "е": "e", "ё": "yo", "ж": "zh", "з": "z", "и": "i",
            "й": "y", "к": "k", "л": "l", "м": "m", "н": "n",
            "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
            "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch",
            "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "",
            "э": "e", "ю": "yu", "я": "ya",
        }
        aliases.add("".join(translit_map.get(ch, ch) for ch in name))

    # Если имя записано латиницей — добавить его кириллический
    # эквивалент и проекцию по раскладке.
    if any("a" <= ch <= "z" for ch in name):
        aliases.add(translit_to_ru(name))
        aliases.add(en_to_ru(name))

    # leet-варианты для каждой собранной формы (ограниченно).
    leet_pool = set()
    for a in list(aliases):
        if 3 <= len(a) <= 12:
            leet_pool |= _leet_variants(a)
    aliases |= leet_pool
    return aliases


def check_pii(pwd: str, profile: dict) -> list:
    """Возвращает список найденных PII-нарушений вида
    ['pii:name(марина)', 'pii:year(1985)', 'pii:phone(6789)'].
    Пустой список означает, что персональные данные в пароле
    не обнаружены."""
    if not profile:
        return []

    pwd_l = pwd.lower()
    issues = []

    fn = (profile.get("first_name") or "").strip()
    if fn and len(fn) >= 3:
        for alias in _name_aliases(fn):
            if len(alias) >= 3 and alias in pwd_l:
                issues.append(f"pii:name({alias})")
                break

    yr = profile.get("birth_year")
    if yr:
        yr_s = str(yr)
        if yr_s in pwd_l:
            issues.append(f"pii:year({yr_s})")
        elif len(yr_s) == 4 and yr_s[-2:] in pwd_l:
            # двузначный год имеет смысл только при длине пароля >= 4,
            # иначе порождается слишком много ложных срабатываний
            if len(pwd_l) >= 4:
                issues.append(f"pii:year({yr_s[-2:]})")

    pt = (profile.get("phone_tail") or "").strip()
    if pt and len(pt) >= 4 and pt in pwd_l:
        issues.append(f"pii:phone({pt})")

    return issues
