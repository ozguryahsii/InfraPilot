# Derleme bağlamı depo köküdür: sözleşme tipleri packages/contracts altından okunur.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
WORKDIR /src/apps/web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN --mount=type=secret,id=extra_ca sh -eu -c '\
  if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
  npm ci --ignore-scripts --no-audit --no-fund'
COPY packages/contracts/schema.d.ts /src/packages/contracts/schema.d.ts
COPY apps/web ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6
COPY infra/web/nginx.conf /etc/nginx/conf.d/default.conf
COPY infra/web/headers.conf /etc/nginx/headers.conf
COPY --from=build /src/apps/web/dist /usr/share/nginx/html
