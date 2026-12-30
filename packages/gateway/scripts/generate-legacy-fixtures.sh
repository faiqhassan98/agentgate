#!/usr/bin/env bash
# Regenerates test/fixtures/legacy/{pre026,pre028}.sql with the REAL older
# gateway builds (test/legacy/generateLegacyFixture.gen.ts). Only needed if the
# fixtures are lost; the normal suites restore the committed files.
#
# Needs: git history, Docker, a throwaway test database in TEST_DATABASE_URL
# (marked as for the integration tests), and the container that serves it in
# PG_CONTAINER (pg_dump runs inside it). The database is dropped and rebuilt.
#
#   TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5433/agentgate_test \
#   PG_CONTAINER=agentgate-postgres-test-1 scripts/generate-legacy-fixtures.sh
set -euo pipefail
: "${TEST_DATABASE_URL:?set TEST_DATABASE_URL (a marked throwaway test database)}"
: "${PG_CONTAINER:?set PG_CONTAINER (the container serving TEST_DATABASE_URL)}"
here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "${work:?}"' EXIT
db="$(node -e 'console.log(new URL(process.argv[1]).pathname.slice(1))' "$TEST_DATABASE_URL")"
mkdir -p "$here/test/fixtures/legacy"

# era  commit   migrations up to
for spec in "pre026 e2ab222 025" "pre028 7986c58 027"; do
  read -r era commit upto <<<"$spec"
  root="$work/$era"
  mkdir -p "$root"
  git -C "$repo" archive "$commit" packages/gateway migrations | tar -x -C "$root"
  ln -s "$here/node_modules" "$root/packages/gateway/node_modules"
  (cd "$root/packages/gateway" && npx tsc --project tsconfig.build.json && npx tsc-alias -p tsconfig.build.json)
  (cd "$here" && LEGACY_UPTO="$upto" LEGACY_OLD_ROOT="$root" PACTRA_SERVER_JS="$root/packages/gateway/dist/server.js" \
     npx jest --testMatch '**/test/legacy/generateLegacyFixture.gen.ts' --runInBand)
  docker exec "$PG_CONTAINER" pg_dump -U postgres --schema=public --inserts --no-owner --no-comments "$db" \
    | sed -e '/^SET transaction_timeout/d' -e '/^\\restrict /d' -e '/^\\unrestrict /d' > "$here/test/fixtures/legacy/$era.sql"
  echo "wrote test/fixtures/legacy/$era.sql (from $commit, migrations up to $upto)"
done
