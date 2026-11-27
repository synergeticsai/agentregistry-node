# syntax=docker/dockerfile:1
# Agent Registry node: the `ar` command line and the node process, built from this repository.
#   docker compose up -d --build          (see README.md)
FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json tsconfig.bundler.json ./
COPY apps/node/package.json apps/node/
COPY apps/api/package.json apps/api/
COPY packages/shared/package.json packages/shared/
COPY packages/chain/package.json packages/chain/
COPY packages/merkle/package.json packages/merkle/
COPY packages/card/package.json packages/card/
COPY packages/verify/package.json packages/verify/
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY smartcontracts/abi smartcontracts/abi
COPY packages packages
COPY apps apps
RUN npm run build

# the node's third-party runtime dependencies only
FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/node/package.json apps/node/
COPY apps/api/package.json apps/api/
COPY packages/shared/package.json packages/shared/
COPY packages/chain/package.json packages/chain/
COPY packages/merkle/package.json packages/merkle/
COPY packages/card/package.json packages/card/
COPY packages/verify/package.json packages/verify/
RUN npm ci --workspace @ar/node --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df
ARG NODE_IMAGE_VERSION=""
ENV NODE_ENV=production DATA_DIR=/data PORT=8443 NODE_IMAGE_VERSION=$NODE_IMAGE_VERSION
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/apps/node/dist ./apps/node/dist
RUN printf '#!/bin/sh\nexec node --enable-source-maps /app/apps/node/dist/main.js "$@"\n' > /usr/local/bin/ar \
 && chmod 755 /usr/local/bin/ar \
 && mkdir -p /data && chown node:node /data && chmod 700 /data
VOLUME /data
USER node
EXPOSE 8443
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8443)+'/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
ENTRYPOINT ["ar"]
CMD ["serve"]
