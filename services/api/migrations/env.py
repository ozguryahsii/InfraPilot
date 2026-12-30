from alembic import context
from sqlalchemy import create_engine

from app.core.config import get_settings
from app.core.models import Base

s = get_settings()
engine = create_engine(s.migration_database_url or s.database_url)
with engine.connect() as conn:
    context.configure(connection=conn, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
