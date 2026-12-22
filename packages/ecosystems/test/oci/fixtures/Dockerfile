# syntax=docker/dockerfile:1.7
# Multi-stage build for the payments service
ARG NODE_VERSION=20.11
ARG DISTRO=alpine
ARG REGISTRY=ghcr.io/acme
ARG UNSET

FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-${DISTRO} AS deps
ARG NODE_VERSION=99
WORKDIR /app
RUN npm ci

FROM deps AS build
RUN npm run build

from golang:1.22.4-bookworm as tools
RUN go install example.com/tool@latest

FROM \
    ${REGISTRY}/distroless-base:${UNSET:-v1.4} \
    AS runtime-base

FROM $UNSET/mystery:1.0

FROM scratch AS empty

FROM docker.io/library/node:20.11-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000
COPY --from=build /app/dist /app
COPY --from=tools /go/bin/tool /usr/local/bin/tool

FROM redis
