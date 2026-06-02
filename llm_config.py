# -*- coding: utf-8 -*-
"""
Конфигурация внешнего LLM-провайдера для функции рекомендаций
(gpt_advice). Провайдер OpenAI-совместимый, поэтому используется
тот же клиент openai.OpenAI — меняются только base_url, модель и
способ получения ключа.

Ключ НЕ хранится в коде. Он берётся (в порядке приоритета):
  1) из переменной окружения соответствующего провайдера;
  2) из текстового файла рядом с этим модулем (одна строка — ключ).

Поддерживаются два провайдера; активный задаётся в PROVIDER:
  • "openrouter" — маршрутизатор OpenRouter (по умолчанию), даёт
    доступ к моделям OpenAI GPT и многим другим;
  • "openai"     — официальный API OpenAI.

В обоих случаях по умолчанию выбрана модель семейства GPT, так что
описание приложения в работе («обращение к OpenAI / модели GPT
через прокси-узел») остаётся в силе: OpenRouter и есть прокси-узел.
"""
import os
from pathlib import Path

# Активный провайдер: "openrouter" или "openai"
PROVIDER = "openrouter"

_HERE = Path(__file__).parent

PROVIDERS = {
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        # Модель OpenAI GPT, проксируемая через OpenRouter.
        # Альтернативы: "openai/gpt-3.5-turbo", "openai/gpt-4o".
        "model": "openai/gpt-4o-mini",
        "key_env": "OPENROUTER_API_KEY",
        "key_file": _HERE / "api_key.txt",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "key_env": "OPENAI_API_KEY",
        "key_file": _HERE / "api_key_openai.txt",
    },
}


def _cfg() -> dict:
    if PROVIDER not in PROVIDERS:
        raise ValueError(f"Неизвестный провайдер: {PROVIDER!r}")
    return PROVIDERS[PROVIDER]


BASE_URL = _cfg()["base_url"]
MODEL = _cfg()["model"]


def get_api_key() -> str:
    """Возвращает ключ активного провайдера: сначала из переменной
    окружения, затем из файла. Если не найден — пустая строка
    (тогда вызов LLM аккуратно завершится сообщением об ошибке,
    не роняя остальное приложение)."""
    cfg = _cfg()

    env_val = os.getenv(cfg["key_env"])
    if env_val and env_val.strip():
        return env_val.strip()

    f = cfg["key_file"]
    try:
        if f.exists():
            text = f.read_text(encoding="utf-8").strip()
            # Игнорируем строки-заглушки/комментарии. Реальный ключ —
            # первая значимая строка без # и без слова-заглушки.
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "ВСТАВЬТЕ" in line.upper() or "ЗАМЕНИТЕ" in line.upper():
                    continue
                return line
    except Exception:
        pass

    return ""
