# -*- coding: utf-8 -*-
"""
Подкидывает в локальную БД набор демонстрационных проверок,
чтобы вкладка «Аналитика» показывала осмысленные цифры.
Запускается один раз перед получением скриншотов для ВКР.
"""
import sys
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from password_checks import audit
from leak_db import is_leaked
import db

# Подбор паролей, который заведомо даст:
#   • часть строк zxcvbn оценит ≥ 3 (длинные с цифрами/спецсимволами)
#   • при этом наш чекер увидит ru_weak (translit / pii)
# то есть метрика «Несогласие с zxcvbn» поднимется до видимого значения.
demo = [
    # (password, profile_or_None, manager_flag)
    ("Marina1985!Plus", {"first_name": "Марина", "birth_year": 1985, "phone_tail": None}, False),
    ("Sergey_2000Best", {"first_name": "Сергей", "birth_year": 2000, "phone_tail": None}, False),
    ("Natasha@1990Cool", {"first_name": "Наташа", "birth_year": 1990, "phone_tail": None}, False),
    ("Ivanov!2003Top", {"first_name": "Иван", "birth_year": 2003, "phone_tail": None}, True),
    ("Lyubov_Moya_2024", None, False),
    ("Druzhba!Sila99", None, False),
    ("ghbdtn_99Long!Pass", None, False),
    ("Privet_2024_Best", None, False),
    ("Schastye2025!Mira", None, True),
    ("Udacha_99_Mira", None, False),
    # Несколько действительно случайных строк — чтобы они дали zxcvbn=4, ru_weak=False
    ("xT9!qP2#zL5%vR8@", None, True),
    ("aB3$kM7&nQ1*rW6^", None, True),
    ("p9X#k2L!m7R$q4N&", None, True),
]

added = 0
for pwd, prof, mgr in demo:
    info = audit(pwd, profile=prof)
    db.save_check(info, is_leaked(pwd), mgr, pwd)
    added += 1
    print(f"  z={info['z_score']}  ru_weak={info.get('ru_weak')}  {pwd!r}")

print(f"\nДобавлено: {added}")
s = db.stats()
print(f"checks={s['checks']}  ru_weak_ratio={s['ru_weak_ratio']}  disagree_ratio={s['disagree_ratio']}")
