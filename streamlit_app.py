# -*- coding: utf-8 -*-
"""
🔐 Secure Password Checker v5
  • моментальный анализ паролей
  • логирование проверок + причин сброса в SQLite
  • аналитическая панель
  • рекомендации через Proxy OpenAI
"""
from streamlit.web import cli as stcli
import sys, secrets, string, numpy as np, pandas as pd, streamlit as st
from streamlit import runtime
runtime.exists()

from password_checks import audit
from leak_db import is_leaked
from policy import SERVICE_POLICIES
import db                               # локальный SQLite‑API

# Модули адаптации под русскоязычный сегмент (PII-PSM-расширение).
# Импорт защищён try/except, чтобы при отсутствии словарей или
# файла русских утечек приложение не падало, а просто продолжило
# работу в режиме базовой функциональности.
try:
    from ru_leaks import is_ru_leaked
    _RU_ENABLED = True
except Exception:
    is_ru_leaked = lambda _p: False
    _RU_ENABLED = False

# ---------- OpenAI-совместимый провайдер (через прокси-узел) ----------
# Ключ и адрес берутся из llm_config.py (ключ — в отдельном файле
# api_key.txt, в код не зашит). По умолчанию — OpenRouter,
# проксирующий модель GPT от OpenAI.
from openai import OpenAI
from llm_config import get_api_key, BASE_URL, MODEL
client = OpenAI(
    api_key=get_api_key() or "missing-key",
    base_url=BASE_URL,
)

def main():
    # ---------- utils ----------
    def gen_pwd(n=20):
        chars = string.ascii_letters + string.digits + "!@#$%^&*-_+="
        return "".join(secrets.choice(chars) for _ in range(n))


    def bar(s): return "▁▂▃▅█"[s] + " " * (4 - s)


    def gpt_advice(info: dict, leaked: bool, mgr: bool) -> str:
        """
        Персональный разбор: сильные и слабые стороны конкретного пароля.
        В подсказку дополнительно передаются признаки русскоязычного
        контекста (раскладка, транслит, PII, попадание в локальный
        русский дамп), благодаря чему рекомендация отражает именно
        те уязвимости, которые игнорирует англоязычная эвристика.
        """
        patt = ", ".join(info["patterns"]) or "нет"
        leak_txt = "⚠️ обнаружен в утечках" if leaked else "не найден в утечках"
        mgr_txt  = "пользователь использует менеджер" if mgr else "менеджер паролей не указан"

        ru_kb = ", ".join(info.get("ru_keyboard", [])) or "нет"
        tr    = ", ".join(info.get("translit", [])) or "нет"
        ru_lk = "⚠️ найден в русском дампе" if info.get("ru_leaked") else "в русском дампе не найден"
        pii   = ", ".join(info.get("pii", [])) or "нет"

        prompt = (
            "Ты — эксперт по информационной безопасности.\n"
            "Проанализируй КОНКРЕТНЫЙ пароль и дай краткий отчёт:\n"
            f"• длина: {info['length']} символов\n"
            f"• энтропия: {info['entropy']:.2f} бит\n"
            f"• zxcvbn‑score: {info['z_score']}/4\n"
            f"• паттерны: {patt}\n"
            f"• утечки (общий список): {leak_txt}\n"
            f"• инверсия раскладки (qwerty→йцукен): {ru_kb}\n"
            f"• обратный транслит: {tr}\n"
            f"• попадание в русский дамп: {ru_lk}\n"
            f"• совпадения с личными данными: {pii}\n"
            f"• {mgr_txt}\n\n"
            "1. За что можно похвалить (если есть).\n"
            "2. Конкретные слабые места именно ЭТОГО пароля. Обязательно отметь, "
            "если пароль раскрывается обратной раскладкой, транслитом или содержит личные данные.\n"
            "3. 2‑3 шагa, как улучшить пароль (или заменить passphrase). "
            "Если найдены русские слова через раскладку/транслит — посоветуй "
            "не маскировать русские слова латиницей, а взять не предсказуемое сочетание.\n"
            "4. Пример более надёжного passphrase на русском (не повторяя текст пароля).\n"
            "Пиши кратко, по пунктам."
        )

        # Если ключ не задан — даём понятную подсказку, а не сырой 401.
        if not get_api_key():
            return ("⚠️ Не задан ключ LLM-провайдера. Впишите ключ OpenRouter "
                    "в файл FinalApp/api_key.txt (или задайте переменную "
                    "окружения OPENROUTER_API_KEY) и обновите страницу.")
        try:
            r = client.chat.completions.create(
                model=MODEL,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=400,
                temperature=0.4,
            )
            return r.choices[0].message.content.strip()
        except Exception as e:
            return f"⚠️ GPT‑ошибка: {e}"


    # ---------- streamlit ----------
    st.set_page_config("Secure Password Checker", "🔐")
    st.title("🔐 Secure Password Checker")

    tabs = st.tabs(["Проверка", "Сброс пароля", "📊 Аналитика", "Генератор", "Политики", "О проекте"])
    tab_check, tab_reset, tab_stats, tab_gen, tab_pol, tab_about = tabs

    # ---- 1. Check ----
    with tab_check:
        pwd = st.text_input("Введите пароль", type="password")
        use_mgr = st.checkbox("Я пользуюсь менеджером паролей")

        # Опциональный профиль пользователя для проверки по PII.
        # Блок свёрнут по умолчанию, чтобы не загромождать интерфейс
        # и сохранить совместимость с прежним сценарием эксплуатации.
        profile = None
        with st.expander("Учитывать персональные данные (для проверки PII)"):
            col_a, col_b, col_c = st.columns(3)
            fn = col_a.text_input("Имя", value="", key="pii_name").strip()
            yr = col_b.text_input("Год рождения", value="", key="pii_year").strip()
            ph = col_c.text_input("Последние 4 цифры телефона", value="", key="pii_phone").strip()
            if fn or yr or ph:
                profile = {
                    "first_name": fn or None,
                    "birth_year": int(yr) if yr.isdigit() and 1900 <= int(yr) <= 2030 else None,
                    "phone_tail": ph or None,
                }

        if pwd:
            info   = audit(pwd, profile=profile)
            leaked = is_leaked(pwd)

            c1, c2, c3 = st.columns(3)
            c1.metric("Длина", info["length"])
            c2.metric("Энтропия", f"{info['entropy']:.1f} бит")
            c3.metric("zxcvbn", f"{info['z_score']}/4 {bar(info['z_score'])}")

            if leaked:
                st.error("Пароль входит в базу утечек!")
            else:
                st.success("Пароль не найден в базе утечек.")

            # Сводный блок паттернов: к существующим англоязычным
            # признакам добавляются находки русского контекста.
            extra = []
            for w in info.get("ru_keyboard", []):
                extra.append(f"раскладка→русский: {w}")
            for w in info.get("translit", []):
                extra.append(f"транслит: {w}")
            for p in info.get("pii", []):
                extra.append(p)
            if info.get("ru_leaked"):
                extra.append("найден в русском дампе утечек")

            all_patterns = list(info["patterns"]) + extra
            if all_patterns:
                st.warning("Паттерны: " + ", ".join(all_patterns))

            st.markdown("### Персональная рекомендация")
            st.write(gpt_advice(info, leaked, use_mgr))

            db.save_check(info, leaked, use_mgr, pwd)
        else:
            st.info("Пароль не введён")

    # ---- 2. Reset ----
    with tab_reset:
        reason_map = {"forgot": "Забыл", "policy": "Требование компании", "fear": "Опасаюсь взлома", "other": "Другое"}
        reason_key = st.radio("Причина смены:", list(reason_map), format_func=reason_map.get)
        old_pwd    = st.text_input("Старый пароль (хэшируется локально)", type="password")
        mgr_rs     = st.checkbox("Использовал менеджер", key="mgr_rs")
        if st.button("Зафиксировать"):
            if old_pwd:
                db.save_reset(reason_key, mgr_rs, old_pwd)
                st.success("Смена зафиксирована!")
            else:
                st.error("Введите старый пароль")

    # ---- 3. Stats ----
    with tab_stats:
        st.subheader("Сводная аналитика")
        s = db.stats()

        m1, m2, m3 = st.columns(3)
        m1.metric("Всего проверок", s["checks"])
        m2.metric("Всего смен", s["resets"])
        m3.metric("Повторов при смене", f"{s['reused_ratio']*100:.0f}%")

        m4, m5 = st.columns(2)
        m4.metric("Средняя длина", f"{s['avg_len']:.1f}")
        m5.metric("Средняя энтропия", f"{s['avg_ent']:.1f} бит")

        st.progress(min(int(s["mgr_ratio"]*100), 100),
                    text=f"Паролей с менеджером: {s['mgr_ratio']*100:.0f}%")

        # Расхождение между zxcvbn и расширенным чекером: доля случаев,
        # когда zxcvbn дал балл 3-4 ("сильный"), а наш чекер пометил
        # пароль слабым по русскому контексту. Это показатель того,
        # на сколько англоязычная эвристика "пропускает" русские
        # паттерны.
        st.markdown("#### Расширение PII-PSM под русский язык")
        rm1, rm2 = st.columns(2)
        rm1.metric(
            "Доля паролей со слабостью\nпо русскому контексту",
            f"{s.get('ru_weak_ratio', 0)*100:.0f}%",
        )
        rm2.metric(
            "Несогласие с zxcvbn\n(он 'сильный', наш — 'слабый')",
            f"{s.get('disagree_ratio', 0)*100:.0f}%",
        )

        st.markdown("#### Топ причин смены")
        if s["top_reasons"]:
            df_r = pd.DataFrame({"Причина": list(s["top_reasons"]), "Количество": list(s["top_reasons"].values())})
            st.bar_chart(df_r.set_index("Причина"))
        else:
            st.write("Ещё нет данных")

    # ---- 4. Generator ----
    with tab_gen:
        n = st.slider("Длина", 12, 40, 20)
        if st.button("Сгенерировать"):
            st.session_state["g"] = gen_pwd(n)
        st.text_input("Ваш новый пароль", value=st.session_state.get("g", ""), key="g_out")

    # ---- 5. Policies ----
    with tab_pol:
        svc = st.selectbox("Сервис", SERVICE_POLICIES)
        p = SERVICE_POLICIES[svc]
        st.write(f"""
    * Мин. длина: **{p['min_len']}**
    * Цифра: **{p['need_digit']}**   •  Спецсимвол: **{p['need_special']}**
    * _{p['note']}_""")

    # ---- 6. About ----
    with tab_about:
        st.write("Локальное приложение для анализа и улучшения паролей. "
                 "Все данные хранятся только в `data/pwd_stats.db`.")

# Если скрипт запускается напрямую
if __name__ == '__main__':
    # Если runtime существует
    if runtime.exists():
        # Вызываем функцию main()
        main()
    # Если runtime не существует
    else:
        # Устанавливаем аргументы командной строки
        sys.argv = ["streamlit", "run", sys.argv[0]]
        # Выходим из программы с помощью функции main() из модуля stcli
        sys.exit(stcli.main())
