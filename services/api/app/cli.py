"""Bakım komutları: python -m app.cli {migrate|seed|reset-demo|clear-cases|bootstrap|create-org|create-user|export-openapi|export-fixtures}"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import session_scope
from app.core.logging import configure

ROOT = Path(__file__).resolve().parent.parent


def migrate() -> None:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(cfg, "head")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="infrapilot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("migrate", "seed", "reset-demo", "bootstrap"):
        sub.add_parser(name)
    for name in ("export-openapi", "export-fixtures"):
        sub.add_parser(name).add_argument("path", type=Path)
    sub.add_parser("clear-cases").add_argument("--yes", action="store_true", help="Sormadan sil")
    o = sub.add_parser("create-org")
    o.add_argument("slug")
    o.add_argument("name")
    u = sub.add_parser("create-user")
    u.add_argument("org_slug")
    u.add_argument("oid", help="Entra ID kullanıcı nesne kimliği")
    u.add_argument("name")
    u.add_argument("role", choices=("viewer", "analyst", "admin"))
    a = ap.parse_args(argv)
    configure()
    s = get_settings()

    if a.cmd in ("migrate", "bootstrap"):
        migrate()
    if a.cmd == "reset-demo":
        from app.demo.seed import reset

        with Session(create_engine(s.migration_database_url or s.database_url)) as db:
            reset(s, db)
            db.commit()
    if a.cmd == "clear-cases":
        clear_cases(a.yes)
    if a.cmd in ("seed", "reset-demo", "bootstrap"):
        from app.demo.seed import ensure_roles, seed

        if s.is_demo:
            print("Demo verisi yüklendi." if seed(s) else "Veri zaten var; seed atlandı.")
        else:
            with session_scope() as db:
                ensure_roles(db)
            print("Roller hazır. Demo verisi bu ortamda yüklenmez.")
    if a.cmd == "create-org":
        create_org(a.slug, a.name)
    if a.cmd == "create-user":
        create_user(a.org_slug, a.oid, a.name, a.role)
    if a.cmd == "export-openapi":
        from app.main import app

        a.path.write_text(
            json.dumps(app.openapi(), ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )
    if a.cmd == "export-fixtures":
        from app.demo.dataset import TZ, build_dataset

        a.path.mkdir(parents=True, exist_ok=True)
        for i in build_dataset(datetime(2026, 12, 30, 9, tzinfo=TZ)):
            (a.path / i.name).write_bytes(i.content)


def clear_cases(yes: bool) -> None:
    from app.core.models import Analysis, AnalystReview, Incident, KnowledgeItem
    from app.demo import seed

    s = get_settings()
    with Session(create_engine(s.migration_database_url or s.database_url)) as db:
        n = [db.scalar(select(func.count()).select_from(m)) for m in (Incident, Analysis, AnalystReview, KnowledgeItem)]
        print(
            "SİLİNECEK: {} vaka, {} AI değerlendirmesi, {} analist kararı, {} bilgi notu; "
            "ayrıca bu vakaların kanıtları, notları ve işleri ile örnek (sentetik) vaka kaynağı.\n"
            "KALACAK: Copilot ve OneDrive bağlantı bilgileri, maskeleme ayarları, kullanıcılar, denetim kaydı.\n"
            "OneDrive'daki dosyalara dokunulmaz. Silinen vakalar geri getirilemez.".format(*n)
        )
        db.rollback()  # soru beklerken tablo kilitli kalmasın
        if not yes and input("Silmek için evet yazıp Enter'a basın: ").strip().lower() != "evet":
            sys.exit("Vazgeçildi, hiçbir şey silinmedi.")
        seed.clear_cases(s, db)
        db.commit()
    print("Temizlendi.")


def create_org(slug: str, name: str) -> None:
    """Gerçek kurum kaydı. Graph kaynağı kapalı ve AI sağlayıcısı seçilmemiş olarak başlar."""
    from app.core import audit
    from app.core.models import MaskPolicy, Organization, Source

    s = get_settings()
    with session_scope() as db:
        org = Organization(slug=slug, name=name, is_demo=False)
        db.add(org)
        db.flush()
        db.add(MaskPolicy(organization_id=org.id, version=1, settings={}, is_active=True))
        db.add(
            Source(
                organization_id=org.id,
                kind="graph",
                name="Kurumsal OneDrive",
                provider=s.graph_provider_name,
                health="not_configured",
                poll_seconds=s.default_poll_seconds,
            )
        )
        audit.record(db, "org.created", org_id=org.id, slug=slug)
    print(f"Kurum oluşturuldu: {slug}")


def create_user(org_slug: str, oid: str, name: str, role: str) -> None:
    from app.core import audit
    from app.core.models import Membership, Organization, User

    with session_scope() as db:
        org = db.scalar(select(Organization).where(Organization.slug == org_slug))
        if not org or org.is_demo:
            sys.exit("Kurum bulunamadı.")
        user = User(email=f"{oid}@oid.invalid", display_name=name, external_subject=oid)
        db.add(user)
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=role))
        audit.record(db, "user.created", org_id=org.id, object_type="user", object_id=user.id, role=role)
    print("Kullanıcı oluşturuldu.")


if __name__ == "__main__":
    main()
