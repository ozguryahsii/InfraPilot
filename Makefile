.PHONY: up down reset-demo contracts test test-api test-web e2e lint audit
API = services/api
WEB = apps/web

up:            ## Demo ortamını kur ve başlat
	docker compose up --build
down:
	docker compose down
reset-demo:    ## Tüm demo verisini siler ve baştan yükler
	docker compose run --rm setup python -m app.cli reset-demo
contracts:     ## OpenAPI ve TypeScript tiplerini koddan üret
	cd $(API) && uv run python -m app.cli export-openapi ../../packages/contracts/openapi.json
	cd packages/contracts && npm ci --ignore-scripts && npm run generate
lint:
	cd $(API) && uv run ruff check app tests migrations && uv run ruff format --check app tests migrations
	cd $(WEB) && npm run typecheck
test: test-api test-web
test-api:      ## TEST_OWNER_URL ile PostgreSQL 16 gerekir (docs/TEST-PLAN.md)
	cd $(API) && uv run pytest -q
test-web:
	cd $(WEB) && npm test
e2e: reset-demo ## Çalışan demo ortamına karşı; veriyi değiştirir
	cd $(WEB) && npm run e2e
audit:
	cd $(API) && uv export --frozen --no-dev --no-emit-project -o /tmp/infrapilot-req.txt -q && uv run pip-audit -r /tmp/infrapilot-req.txt --disable-pip
	cd $(WEB) && npm audit --omit=dev
