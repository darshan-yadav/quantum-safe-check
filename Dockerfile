# Node 26 ships an OpenSSL with ML-KEM. The app exits at startup if the linked OpenSSL is older than 3.5.
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f

ENV NODE_ENV=production HOST=0.0.0.0 PORT=8787
WORKDIR /app
COPY package.json cli.js server.js ./
COPY lib ./lib
COPY public ./public

USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8787/api/health || exit 1

# `docker run IMAGE` starts the web app. `docker run IMAGE example.com` runs a CLI check.
ENTRYPOINT ["node", "cli.js"]
CMD ["serve"]
