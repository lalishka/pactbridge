FROM node:24-alpine

WORKDIR /app

COPY package.json ./
COPY bin/ ./bin/
COPY src/ ./src/
COPY public/ ./public/
COPY scripts/ ./scripts/

RUN mkdir -p /data && chown -R node:node /data /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4310
ENV PACT_DB=/data/pactbridge.db
ENV ALLOW_DEMO_SWITCHER=false
ENV AUTO_SEED=false

USER node
EXPOSE 4310

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4310/api/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "--no-warnings", "src/server.mjs"]
