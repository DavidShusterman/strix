# Test fixture for dockerfile.yaml (root user variant: no USER instruction).
# All credential values are fake fixture filler.
FROM node:20-alpine
WORKDIR /app

# ruleid: 8200.dockerfile.curl-pipe-shell
RUN curl -fsSL https://install.example.com/setup.sh | sh
# ruleid: 8200.dockerfile.curl-pipe-shell
RUN apk add --no-cache bash && wget -qO- https://install.example.com/tool.sh | sudo bash
# ruleid: 8200.dockerfile.curl-pipe-shell
RUN curl -fsSL https://install.example.com/setup.sh \
    | bash -s -- --yes
# ok: 8200.dockerfile.curl-pipe-shell
RUN curl -fsSL -o /tmp/tool.tgz https://downloads.example.com/tool-1.2.3.tgz \
    && echo "0000000000000000000000000000000000000000000000000000000000000000  /tmp/tool.tgz" | sha256sum -c -
# ok: 8200.dockerfile.curl-pipe-shell
RUN curl -fsSL https://api.example.com/version | grep -q stable
# ok: 8200.dockerfile.curl-pipe-shell
RUN npm ci --omit=dev

# ruleid: 8200.dockerfile.add-remote-url
ADD https://downloads.example.com/tool-latest.tar.gz /opt/tool.tar.gz
# ruleid: 8200.dockerfile.add-remote-url
ADD --chown=node:node http://downloads.example.com/agent.sh /usr/local/bin/agent.sh
# ok: 8200.dockerfile.add-remote-url
ADD --checksum=sha256:0000000000000000000000000000000000000000000000000000000000000000 https://downloads.example.com/tool-1.2.3.tar.gz /opt/tool.tar.gz
# ok: 8200.dockerfile.add-remote-url
ADD ./vendor/tool.tar.gz /opt/
# ok: 8200.dockerfile.add-remote-url
COPY package.json package-lock.json ./

# ruleid: 8200.dockerfile.secret-in-env-or-arg
ENV DB_PASSWORD=fixture-not-real-0001
# ruleid: 8200.dockerfile.secret-in-env-or-arg
ARG NPM_TOKEN=fixture0000notreal0000
# ruleid: 8200.dockerfile.secret-in-env-or-arg
ENV NODE_ENV=production JWT_SECRET="fixture-not-real-0002"
# ruleid: 8200.dockerfile.secret-in-env-or-arg
ENV API_KEY fixture0000notreal0000
# ok: 8200.dockerfile.secret-in-env-or-arg
ARG NPM_TOKEN
# ok: 8200.dockerfile.secret-in-env-or-arg
ENV NODE_ENV=production
# ok: 8200.dockerfile.secret-in-env-or-arg
ENV DB_PASSWORD=""
# ok: 8200.dockerfile.secret-in-env-or-arg
ENV DB_PASSWORD_FILE=/run/secrets/db_password PORT=3000

# ruleid: 8200.dockerfile.copy-secret-file
COPY .env /app/.env
# ruleid: 8200.dockerfile.copy-secret-file
COPY --chown=node:node keys/id_rsa /root/.ssh/id_rsa
# ruleid: 8200.dockerfile.copy-secret-file
ADD .npmrc ./
# ruleid: 8200.dockerfile.copy-secret-file
COPY config/.env.production ./
# ok: 8200.dockerfile.copy-secret-file
COPY .env.example ./
# ok: 8200.dockerfile.copy-secret-file
COPY src/ ./src/
# ok: 8200.dockerfile.copy-secret-file
COPY package.json ./

# ruleid: 8200.dockerfile.insecure-download
RUN curl -k -o /tmp/a.tgz https://downloads.example.com/a.tgz
# ruleid: 8200.dockerfile.insecure-download
RUN wget --no-check-certificate https://downloads.example.com/a.tgz
# ruleid: 8200.dockerfile.insecure-download
RUN npm config set strict-ssl false && npm ci
# ok: 8200.dockerfile.insecure-download
RUN curl -fsSL -o /tmp/a.tgz https://downloads.example.com/a.tgz
# ok: 8200.dockerfile.insecure-download
RUN pip install --no-cache-dir -r requirements.txt

EXPOSE 3000
# No USER instruction so far: both start instructions run as root.
# ruleid: 8200.dockerfile.container-runs-as-root
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
# ruleid: 8200.dockerfile.container-runs-as-root
CMD ["node", "server.js"]

# Second stage of the fixture: root is used for setup, then dropped.
FROM node:20-alpine AS hardened
# ok: 8200.dockerfile.container-runs-as-root
USER root
RUN apk add --no-cache tini
USER node
# ok: 8200.dockerfile.container-runs-as-root
ENTRYPOINT ["/sbin/tini", "--"]
# ok: 8200.dockerfile.container-runs-as-root
CMD ["node", "server.js"]

# Third stage: the last USER switches back to root.
FROM node:20-alpine AS regressed
USER node
# ruleid: 8200.dockerfile.container-runs-as-root
USER root
