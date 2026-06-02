# -*- coding: utf-8 -*-
"""
Генератор синтетического тестового корпуса для бенчмарка.

В корпус включаются образцы, типичные для русскоязычного
сегмента и НЕ совпадающие построчно с локальным дампом
ru_leaks.txt: имена + год, русские слова в латинской раскладке
+ суффикс, обратный транслит + капитализация и т. п.
Корпус нужен для замера детекционной способности
расширенного чекера (раскладка, транслит, PII) изолированно
от тривиальной проверки по дампу.
"""

import random
import string
from pathlib import Path

OUT = Path(__file__).parent / "data" / "bench_corpus.txt"
RU_LEAKS = Path(__file__).parent / "data" / "ru_leaks.txt"

random.seed(42)

names_lat = [
    "Marina", "Natasha", "Sergey", "Dmitry", "Ekaterina", "Anastasia",
    "Vladimir", "Sasha", "Olga", "Tatiana", "Andrei", "Pavel", "Mikhail",
    "Vasily", "Konstantin", "Roman", "Yuri", "Igor", "Boris", "Anton",
    "Maxim", "Nikita", "Artem", "Ksenia", "Polina", "Svetlana", "Larisa",
    "Galina", "Veronika", "Karina", "Diana", "Yulia", "Margarita",
]

ru_qwerty = [
    "ghbdtn",  # привет
    "gfhjkm",  # пароль
    "vfvf",    # мама
    "gfgf",    # папа
    "ldjhybr", # дворник
    "ldj",     # для
    "hjvfy",   # роман
    "ktyf",    # лена
    ".k.,k.",  # люблю
    "yfcnz",   # настя
    "vfqrk",   # майкл
    "abrcfnjh",# фиксатор
    "vfhbyf",  # марина
    "rfntyf",  # катена
    "fhntv",   # артем
    "yfgjktjy",# наполеон
    "vfvjxrf", # мамочка
    "cjkywt",  # солнце
]

translit_words = [
    "lyubov", "schastye", "udacha", "mechta", "nadezhda", "vera",
    "krasota", "doroga", "rodina", "semya", "druzhba",
    "rossiya", "moskva", "piter", "siberia", "ural", "krym",
]

# Не используем простые "qwerty", "1234" — они уже есть в дампе.
exotic_suffixes = ["_2024", "_2025", "!!!", "Top", "Best", "_secret", "?!"]


def random_strong() -> str:
    """Действительно случайная строка из латиницы + цифр + спецсимволов."""
    alpha = string.ascii_letters + string.digits + "!@#$%^&*-_+="
    return "".join(random.choice(alpha) for _ in range(random.randint(16, 24)))


def gen_pii_like():
    name = random.choice(names_lat)
    year = random.randint(1955, 2007)
    pattern = random.choice([
        f"{name}{year}",
        f"{name}_{year}",
        f"{name}!{year}",
        f"{name.lower()}{year}",
        f"{year}{name}",
        f"{name}{year}!",
    ])
    return pattern


def gen_qwerty_shift():
    base = random.choice(ru_qwerty)
    suf = random.choice(["", str(random.randint(1, 9999)), random.choice(exotic_suffixes)])
    return base + suf


def gen_translit():
    base = random.choice(translit_words)
    suf = random.choice(["", str(random.randint(1, 9999)), random.choice(exotic_suffixes)])
    return base.capitalize() + suf


def main(target=2000):
    existing = set()
    if RU_LEAKS.exists():
        with RU_LEAKS.open(encoding="utf-8") as f:
            existing = {l.strip() for l in f if l.strip()}

    out = []
    while len(out) < target:
        roll = random.random()
        if roll < 0.40:
            pwd = gen_pii_like()
        elif roll < 0.65:
            pwd = gen_qwerty_shift()
        elif roll < 0.85:
            pwd = gen_translit()
        else:
            pwd = random_strong()
        if pwd in existing:
            continue
        out.append(pwd)

    OUT.write_text("\n".join(out), encoding="utf-8")
    print(f"Записано {len(out)} паролей в {OUT}")
    print("Примеры:")
    for p in out[:15]:
        print("  ", p)


if __name__ == "__main__":
    main()
