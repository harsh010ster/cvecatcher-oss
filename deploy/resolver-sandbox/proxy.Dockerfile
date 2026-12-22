# Egress proxy for the resolver sandbox (allow-listed registry hosts only, no private addresses).
# Build from the repository root:
#   docker build -f deploy/resolver-sandbox/proxy.Dockerfile -t cvecatcher/resolver-egress:1 .
FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
COPY packages/resolver-sandbox/src/egress/proxy.ts /opt/cvc/proxy.ts
USER node
EXPOSE 3128
ENTRYPOINT ["node", "--experimental-strip-types", "--no-warnings", "/opt/cvc/proxy.ts"]
