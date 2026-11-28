# GLOW-GODFATHER-HOST — Single-Listener Public MCP Gateway Container
# Zero npm dependencies + Zero Python third-party dependencies.
# Mount or copy your verified private-runtime/ bundle at /app/private-runtime before building/starting.
FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-minimal \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json ./
COPY scripts ./scripts
COPY src ./src
COPY SECURITY_BOUNDARY.md PRIVACY.md HOSTINGER_PUBLIC_NODE_DEPLOYMENT_PROFILE_v0.1.0.json ./

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3000
EXPOSE 3000

CMD ["npm", "start"]
