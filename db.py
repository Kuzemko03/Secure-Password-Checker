"""
Создание и упрощённый ORM для:
  • PasswordCheck (все проверки)
  • PasswordReset (причины сброса)
"""

from datetime import datetime
from hashlib import sha1
from pathlib import Path
from sqlalchemy import (
    create_engine, Column, Integer, Float, Boolean, String, DateTime, func,
    inspect, text,
)
from sqlalchemy.orm import declarative_base, Session

_DB_PATH = Path(__file__).parent / "data" / "pwd_stats.db"
engine = create_engine(f"sqlite:///{_DB_PATH}", echo=False, future=True)
Base = declarative_base()


class PasswordCheck(Base):
    __tablename__ = "checks"
    id        = Column(Integer, primary_key=True)
    ts_utc    = Column(DateTime, default=datetime.utcnow)
    length    = Column(Integer, nullable=False)
    entropy   = Column(Float,   nullable=False)
    z_score   = Column(Integer, nullable=False)
    leaked    = Column(Boolean, nullable=False)
    patterns  = Column(String,  nullable=True)
    manager   = Column(Boolean, nullable=False, default=False)
    pwd_hash  = Column(String,  nullable=False)      # SHA‑1 от пароля
    # Поля, добавленные при расширении PII-PSM под русскоязычный сегмент.
    # Все они nullable, чтобы старая база (без столбцов) подхватывалась
    # без миграции — миграция выполняется в _migrate() ниже.
    ru_keyboard = Column(String,  nullable=True)
    translit    = Column(String,  nullable=True)
    ru_leaked   = Column(Boolean, nullable=True, default=False)
    pii_hits    = Column(String,  nullable=True)
    ru_weak     = Column(Boolean, nullable=True, default=False)


class PasswordReset(Base):
    __tablename__ = "resets"
    id        = Column(Integer, primary_key=True)
    ts_utc    = Column(DateTime, default=datetime.utcnow)
    reason    = Column(String,  nullable=False)      # forgot / policy / fear / other
    manager   = Column(Boolean, nullable=False)
    reused    = Column(Boolean, nullable=False)      # этот пароль встречался ранее?


def _migrate():
    """Доводит схему уже существующей базы до актуальной — добавляет
    новые столбцы checks, если их нет. На пустой базе вызов
    create_all() сразу создаёт таблицу с полным набором полей, и
    _migrate() ничего не делает."""
    inspector = inspect(engine)
    if "checks" not in inspector.get_table_names():
        return
    existing = {c["name"] for c in inspector.get_columns("checks")}
    new_cols = [
        ("ru_keyboard", "TEXT"),
        ("translit",    "TEXT"),
        ("ru_leaked",   "BOOLEAN"),
        ("pii_hits",    "TEXT"),
        ("ru_weak",     "BOOLEAN"),
    ]
    with engine.begin() as conn:
        for name, sql_type in new_cols:
            if name not in existing:
                conn.execute(text(f"ALTER TABLE checks ADD COLUMN {name} {sql_type}"))


Base.metadata.create_all(engine)
_migrate()


# ---------- API, которое будет вызывать Streamlit -----------------
def save_check(info: dict, leaked: bool, manager: bool, pwd: str):
    pwd_hash = sha1(pwd.encode()).hexdigest()
    with Session(engine) as s:
        s.add(PasswordCheck(
            length      = info["length"],
            entropy     = info["entropy"],
            z_score     = info["z_score"],
            leaked      = leaked,
            patterns    = ",".join(info.get("patterns", [])),
            manager     = manager,
            pwd_hash    = pwd_hash,
            ru_keyboard = ",".join(info.get("ru_keyboard", [])) or None,
            translit    = ",".join(info.get("translit", [])) or None,
            ru_leaked   = bool(info.get("ru_leaked", False)),
            pii_hits    = ",".join(info.get("pii", [])) or None,
            ru_weak     = bool(info.get("ru_weak", False)),
        ))
        s.commit()


def save_reset(reason: str, manager: bool, pwd: str):
    pwd_hash = sha1(pwd.encode()).hexdigest()
    # считался ли такой хэш раньше?
    with Session(engine) as s:
        reused = bool(s.query(PasswordCheck).filter_by(pwd_hash=pwd_hash).first())
        s.add(PasswordReset(reason=reason, manager=manager, reused=reused))
        s.commit()


def stats():
    """Возврат агрегатов для панели аналитики."""
    with Session(engine) as s:
        total_checks = s.query(func.count(PasswordCheck.id)).scalar() or 0
        total_resets = s.query(func.count(PasswordReset.id)).scalar() or 0

        avg_len = s.query(func.avg(PasswordCheck.length)).scalar() or 0
        avg_ent = s.query(func.avg(PasswordCheck.entropy)).scalar() or 0

        mgr_ratio = (
            s.query(func.avg(func.cast(PasswordCheck.manager, Float))).scalar() or 0
        )

        reused_ratio = (
            s.query(func.avg(func.cast(PasswordReset.reused, Float))).scalar() or 0
        )

        # топ‑3 причин
        reasons = (
            s.query(PasswordReset.reason, func.count())
            .group_by(PasswordReset.reason)
            .order_by(func.count().desc())
            .limit(3)
            .all()
        )
        # Доля проверок, помеченных русским контекстом как слабые,
        # — независимо от вердикта zxcvbn. Используется в панели
        # аналитики для оценки эффекта от расширения PII-PSM.
        ru_weak_total = (
            s.query(func.count(PasswordCheck.id))
             .filter(PasswordCheck.ru_weak == True)
             .scalar() or 0
        )
        ru_weak_ratio = (ru_weak_total / total_checks) if total_checks else 0.0

        # Доля проверок, в которых zxcvbn вернул "сильный" вердикт
        # (score >= 3), а наш расширенный чекер пометил пароль как
        # слабый по русскому контексту. Это и есть "несогласие",
        # о котором речь в работе.
        disagree = (
            s.query(func.count(PasswordCheck.id))
             .filter(PasswordCheck.ru_weak == True)
             .filter(PasswordCheck.z_score >= 3)
             .scalar() or 0
        )
        disagree_ratio = (disagree / total_checks) if total_checks else 0.0

        return dict(
            checks=total_checks,
            resets=total_resets,
            avg_len=round(avg_len, 2),
            avg_ent=round(avg_ent, 2),
            mgr_ratio=round(mgr_ratio, 2),
            reused_ratio=round(reused_ratio, 2),
            top_reasons={r: c for r, c in reasons},
            ru_weak_ratio=round(ru_weak_ratio, 3),
            disagree_ratio=round(disagree_ratio, 3),
        )
