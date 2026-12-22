# syntax=docker/dockerfile:1.10
#
# cvecatcher backup: nightly encrypted Postgres dumps to S3-compatible storage, local base backups for
# point-in-time recovery, and the restore tool. Same Postgres major version as the server (pg_dump must not be older).
#
# Tools come from Debian bookworm (signed apt repositories): age (encryption to a public key: the server cannot
# decrypt its own backups), rclone (any S3-compatible provider), tini.
ARG POSTGRES_VERSION=16.4
FROM postgres:${POSTGRES_VERSION}
RUN apt-get update \
 && apt-get install -y --no-install-recommends age rclone tini ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /backups /state /wal-archive \
 && chown postgres:postgres /backups /state /wal-archive
COPY --chmod=0755 backup.sh restore.sh basebackup.sh entrypoint.sh healthcheck.sh pitr.sh lib.sh /usr/local/bin/vc/
ENV PATH=/usr/local/bin/vc:/usr/lib/postgresql/16/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/tmp RCLONE_CONFIG=/dev/null
# uid 999 = the postgres user of the postgres image, so the WAL archive the server writes is readable here.
USER 999:999
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/tini", "--", "entrypoint.sh"]
CMD ["schedule"]
