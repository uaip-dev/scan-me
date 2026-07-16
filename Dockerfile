# Scan Me — passive website security scanner (Node/Express).
#
# Passive-only image: the optional "deep render" feature (@uaip/locator +
# Chromium) is intentionally excluded here, so we skip the Playwright browser
# download entirely. deep.js degrades gracefully when no browser is present.
FROM node:20-slim AS runtime

ENV NODE_ENV=production \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

WORKDIR /app

# Install production dependencies against the lockfile. The browser download is
# skipped via the env above, so this stays small and fast.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# App source + committed datasets (data/retire-jsrepository.json, data/wappalyzer).
# data/history.json is gitignored + .dockerignored; it's created at runtime.
COPY . .

# Run as the non-root 'node' user; give it write access to data/ for history.json.
RUN chown -R node:node /app
USER node

# Cloud Run injects PORT (8080); server.js reads process.env.PORT.
EXPOSE 8080
CMD ["node", "server.js"]
