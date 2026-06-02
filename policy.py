"""
Мини‑справочник требований популярных сервисов.
Можно расширять вручную или скриптами.
"""

SERVICE_POLICIES = {
    "GitHub": {
        "min_len": 8,
        "need_digit": False,
        "need_special": False,
        "note": "рекомендуется passphrase + 2FA",
    },
    "Microsoft": {
        "min_len": 8,
        "need_digit": True,
        "need_special": True,
        "note": "политика 2024‑01, комплексная проверка",
    },
    "Google": {
        "min_len": 8,
        "need_digit": False,
        "need_special": False,
        "note": "основной акцент на 2‑факторной авторизации",
    },
    "AWS": {
        "min_len": 8,
        "need_digit": True,
        "need_special": True,
        "note": "IAM Password Policy, 2023‑11",
    },
}
