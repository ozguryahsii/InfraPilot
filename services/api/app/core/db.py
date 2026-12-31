from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


@lru_cache
def get_engine() -> Engine:
    # hide_parameters: hata izlerine sorgu parametresi (olası hassas veri) sızmasın.
    return create_engine(
        get_settings().database_url,
        pool_pre_ping=True,
        hide_parameters=True,
        pool_size=10,
        connect_args={"options": "-c timezone=utc -c statement_timeout=30000"},
    )


@lru_cache
def _factory() -> sessionmaker[Session]:
    return sessionmaker(get_engine(), expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    with _factory()() as s:
        try:
            yield s
            s.commit()
        except BaseException:
            s.rollback()
            raise


def get_db() -> Iterator[Session]:
    """scope="function" ile kullanın: aksi hâlde yanıt, kayıt tamamlanmadan gönderilir."""
    with session_scope() as s:
        yield s
