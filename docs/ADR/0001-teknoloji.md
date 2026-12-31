# Teknoloji ve tek depo

Durum: kabul edildi, 2026-12-30

**Karar.** FastAPI, SQLAlchemy, PostgreSQL 16; React, Vite, TypeScript. Tek depo, OpenAPI'den üretilen tipler, kuyruk için PostgreSQL.

**Neden.** Az bileşen, tek komutla kurulum. Beklenen hacim için ayrı mesaj kuyruğu gerekmez.

**Sonuç.** Hacim artarsa kuyruk `app/worker/queue.py` arkasında değiştirilebilir. API değişince `make contracts` çalıştırılır; CI farkı yakalar.
