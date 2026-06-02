# -*- coding: utf-8 -*-
"""
Сравнительный замер: на корпусе паролей одновременно
запускается zxcvbn и расширенный чекер (с учётом
русскоязычного контекста). Выводятся:

  • доля паролей, помеченных zxcvbn как "сильные" (score ≥ 3);
  • доля паролей, помеченных расширенным чекером как "сильные"
    (zxcvbn ≥ 3 И отсутствуют признаки русского контекста:
    раскладка, транслит, попадание в локальный русский дамп,
    PII-вхождения);
  • доля прямых расхождений: zxcvbn вернул "сильный", а
    расширенный чекер — "слабый".

Скрипт предназначен для воспроизведения числовых данных,
приводимых в подразделе 2.3 ВКР, и для проверки гипотезы
о том, что англоязычная эвристика систематически недооценивает
угрозу для паролей, выбранных русскоязычными пользователями.

Запуск:
    python bench_zxcvbn.py data/ru_leaks.txt
    python bench_zxcvbn.py path/to/custom_corpus.txt --limit 5000
"""

import argparse
import sys
import io
from pathlib import Path

# В Windows консоль по умолчанию использует cp1251 / cp866, что
# валит вывод unicode-символов (≥, →, кириллица). Принудительно
# переключаем stdout/stderr на UTF-8.
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from password_checks import audit


def classify(pwd: str) -> dict:
    info = audit(pwd)
    z_strong = info["z_score"] >= 3
    ours_strong = z_strong and not info.get("ru_weak", False)
    return {
        "zxcvbn_strong": z_strong,
        "ours_strong": ours_strong,
        "z_score": info["z_score"],
        "ru_weak": info.get("ru_weak", False),
        "ru_keyboard": info.get("ru_keyboard", []),
        "translit": info.get("translit", []),
        "ru_leaked": info.get("ru_leaked", False),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus", help="файл с паролями (по одному на строку)")
    ap.add_argument("--limit", type=int, default=None,
                    help="ограничить число паролей для прогона")
    ap.add_argument("--verbose", action="store_true",
                    help="печатать каждое расхождение построчно")
    args = ap.parse_args()

    path = Path(args.corpus)
    if not path.exists():
        sys.exit(f"Файл не найден: {path}")

    total = 0
    z_strong = 0
    o_strong = 0
    disagree = 0
    layout_hits = 0
    translit_hits = 0
    ruleak_hits = 0

    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            pwd = line.strip()
            if not pwd:
                continue
            if args.limit and total >= args.limit:
                break
            r = classify(pwd)
            total += 1
            if r["zxcvbn_strong"]:
                z_strong += 1
            if r["ours_strong"]:
                o_strong += 1
            if r["zxcvbn_strong"] and not r["ours_strong"]:
                disagree += 1
                if args.verbose:
                    print(f"DISAGREE  z={r['z_score']}  {pwd!r}  → "
                          f"layout={r['ru_keyboard']}  translit={r['translit']}  "
                          f"ru_leak={r['ru_leaked']}")
            if r["ru_keyboard"]:
                layout_hits += 1
            if r["translit"]:
                translit_hits += 1
            if r["ru_leaked"]:
                ruleak_hits += 1

    if total == 0:
        sys.exit("Пустой корпус.")

    def pct(x):
        return f"{100 * x / total:.2f}%"

    print(f"\nКорпус: {path}")
    print(f"Всего паролей: {total}")
    print(f"zxcvbn 'сильный' (score ≥ 3):    {z_strong:>7d}  ({pct(z_strong)})")
    print(f"Наш чекер 'сильный':             {o_strong:>7d}  ({pct(o_strong)})")
    print(f"Расхождений (zxcvbn ↑ / наш ↓):  {disagree:>7d}  ({pct(disagree)})")
    print(f"  ├─ через инверсию раскладки:   {layout_hits:>7d}  ({pct(layout_hits)})")
    print(f"  ├─ через обратный транслит:    {translit_hits:>7d}  ({pct(translit_hits)})")
    print(f"  └─ через локальный ru-дамп:    {ruleak_hits:>7d}  ({pct(ruleak_hits)})")


if __name__ == "__main__":
    main()
