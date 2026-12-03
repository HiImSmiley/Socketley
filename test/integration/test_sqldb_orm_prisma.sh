#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# Prisma 6 as its user drives it against the engine: migrate dev of a schema with relations, an enum, Json, Decimal,
# BigInt, Bytes and arrays, migrate status, db pull reading the models back, migrate diff with nothing left, and the
# client's queries -- nested writes, filters, relations, aggregates, upserts, errors, transactions, raw SQL -- each
# answer compared with Postgres 18.7's. SQL_PRISMA_DIR names a directory whose node_modules hold prisma and
# @prisma/client 6 (npm install prisma@6 @prisma/client@6); without it the test is skipped.
#
# What it catches:
#   * the schema engine's describe queries answered otherwise than Postgres does (a parameter's type, a missing
#     catalog function, a table without its row type: db pull then finds no columns)
#   * a client query whose answer differs from Postgres'

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PD=${SQL_PRISMA_DIR:-}
{ [ -n "$PD" ] && [ -x "$PD/node_modules/.bin/prisma" ] && command -v node >/dev/null; } ||
    { echo "  SKIP: SQL_PRISMA_DIR with prisma 6 in its node_modules, and node, are required"; exit 0; }

daemon_isolate sqldb_orm_prisma
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1987))

PASS=0; FAIL=0; TOTAL=0
has() { TOTAL=$((TOTAL+1))
        if grep -qE -- "$2" <<<"$1"; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]:"; tail -15 <<<"$1" | sed 's/^/    /'; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: Prisma 6 against the engine ==="

sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P"

A="$T/app"
mkdir -p "$A/prisma"
ln -s "$PD/node_modules" "$A/node_modules"
echo '{ "name": "orm-prisma", "private": true, "type": "module" }' > "$A/package.json"
cat > "$A/prisma/schema.prisma" <<'SCHEMA'
generator client {
  provider = "prisma-client-js"
}

datasource db {
  provider          = "postgresql"
  url               = env("DATABASE_URL")
}

enum Role {
  USER
  ADMIN
}

model User {
  id        Int       @id @default(autoincrement())
  email     String    @unique
  name      String?
  role      Role      @default(USER)
  createdAt DateTime  @default(now()) @db.Timestamptz(3)
  balance   Decimal   @default(0) @db.Decimal(12, 2)
  big       BigInt    @default(0)
  tags      String[]
  meta      Json?
  avatar    Bytes?
  posts     Post[]
  profile   Profile?
  @@index([name])
}

model Profile {
  id     Int    @id @default(autoincrement())
  bio    String
  userId Int    @unique
  user   User   @relation(fields: [userId], references: [id], onDelete: Cascade)
}

model Post {
  id         Int        @id @default(autoincrement())
  title      String     @db.VarChar(200)
  published  Boolean    @default(false)
  views      Int        @default(0)
  authorId   Int
  author     User       @relation(fields: [authorId], references: [id], onDelete: Cascade)
  categories Category[]
  @@unique([authorId, title])
}

model Category {
  id    Int    @id @default(autoincrement())
  name  String @unique
  posts Post[]
}
SCHEMA
cat > "$A/test.mjs" <<'SCRIPT'
import { PrismaClient, Prisma } from '@prisma/client';
const p = new PrismaClient();
const out = (label, v) => console.log(label + ' ' + JSON.stringify(v, (k, x) => typeof x === 'bigint' ? x.toString() + 'n' : x));
const strip = (u) => { if (!u) return u; const { createdAt, ...r } = u; return r; };
try {
  const a = await p.user.create({ data: { email: 'a@x.io', name: 'Ann', tags: ['x', 'y'], meta: { k: [1, 2], s: 'v' }, balance: '12.50', big: 9007199254740993n, avatar: Buffer.from([0, 1, 255]),
    profile: { create: { bio: 'hi' } }, posts: { create: [{ title: 'one', views: 3, categories: { create: [{ name: 'c1' }, { name: 'c2' }] } }, { title: 'two', published: true }] } }, include: { profile: true, posts: { include: { categories: true }, orderBy: { id: 'asc' } } } });
  out('create', strip(a));
  await p.user.createMany({ data: [{ email: 'b@x.io', name: 'bob', role: 'ADMIN' }, { email: 'c@x.io' }, { email: 'a@x.io' }], skipDuplicates: true });
  out('count', await p.user.count());
  out('insensitive', (await p.user.findMany({ where: { name: { contains: 'B', mode: 'insensitive' } }, select: { email: true } })));
  out('startsWith', await p.user.findMany({ where: { email: { startsWith: 'a' } }, select: { id: true } }));
  out('nullname', await p.user.findMany({ where: { name: null }, select: { email: true } }));
  out('hasTag', await p.user.findMany({ where: { tags: { has: 'y' } }, select: { email: true } }));
  out('json', await p.user.findMany({ where: { meta: { path: ['s'], equals: 'v' } }, select: { email: true } }));
  out('enum', await p.user.findMany({ where: { role: 'ADMIN' }, select: { email: true, role: true } }));
  out('orderPage', await p.user.findMany({ orderBy: [{ name: { sort: 'asc', nulls: 'last' } }, { id: 'desc' }], skip: 1, take: 2, select: { email: true } }));
  out('cursor', await p.post.findMany({ cursor: { id: 1 }, skip: 1, take: 5, select: { title: true } }));
  out('relFilter', await p.user.findMany({ where: { posts: { some: { published: true } } }, select: { email: true } }));
  out('relNone', await p.user.findMany({ where: { posts: { none: {} } }, select: { email: true }, orderBy: { email: 'asc' } }));
  out('countRel', await p.user.findMany({ select: { email: true, _count: { select: { posts: true } } }, orderBy: { id: 'asc' } }));
  out('agg', await p.post.aggregate({ _sum: { views: true }, _avg: { views: true }, _max: { title: true }, _count: true }));
  out('groupBy', await p.post.groupBy({ by: ['published'], _count: { _all: true }, orderBy: { published: 'asc' } }));
  out('upsert', strip(await p.user.upsert({ where: { email: 'c@x.io' }, update: { name: 'Cy', balance: { increment: 1.25 } }, create: { email: 'c@x.io' }, select: { email: true, name: true, balance: true } })));
  out('updateMany', await p.post.updateMany({ where: { published: false }, data: { views: { increment: 10 } } }));
  out('m2m', await p.category.findMany({ include: { posts: { select: { title: true } } }, orderBy: { name: 'asc' } }));
  out('bytesBig', await p.user.findUnique({ where: { email: 'a@x.io' }, select: { avatar: true, big: true, balance: true, tags: true, meta: true } }));
  try { await p.user.create({ data: { email: 'a@x.io' } }); } catch (e) { out('unique', e.code + ' ' + JSON.stringify(e.meta)); }
  try { await p.post.create({ data: { title: 'x', authorId: 999 } }); } catch (e) { out('fk', e.code); }
  try {
    await p.$transaction(async (tx) => { await tx.user.update({ where: { email: 'b@x.io' }, data: { name: 'B2' } }); throw new Error('roll'); });
  } catch (e) { out('txRoll', e.message); }
  out('afterRoll', await p.user.findUnique({ where: { email: 'b@x.io' }, select: { name: true } }));
  out('batch', (await p.$transaction([p.user.count(), p.post.count()])));
  out('raw', await p.$queryRaw`SELECT ${1}::int + 1 AS two, ${'s'} || 't' AS st, now() IS NOT NULL AS ok`);
  out('rawExec', await p.$executeRaw`UPDATE "Post" SET views = views + 1 WHERE views > ${5}`);
  out('deleteCascade', await p.user.delete({ where: { email: 'a@x.io' }, select: { email: true } }));
  out('afterDelete', [await p.post.count(), await p.profile.count()]);
  out('decimal', (await p.user.findMany({ where: { balance: { gt: new Prisma.Decimal('1') } }, select: { balance: true } })).map(u => u.balance.toString()));
} catch (e) { console.log('FATAL', e.code, e.message.split('\n').slice(-3).join(' | ')); process.exitCode = 1; }
finally { await p.$disconnect(); }
SCRIPT
cat > "$A/expected.txt" <<'EXPECTED'
create {"id":1,"email":"a@x.io","name":"Ann","role":"USER","balance":"12.5","big":"9007199254740993n","tags":["x","y"],"meta":{"k":[1,2],"s":"v"},"avatar":{"0":0,"1":1,"2":255},"profile":{"id":1,"bio":"hi","userId":1},"posts":[{"id":1,"title":"one","published":false,"views":3,"authorId":1,"categories":[{"id":1,"name":"c1"},{"id":2,"name":"c2"}]},{"id":2,"title":"two","published":true,"views":0,"authorId":1,"categories":[]}]}
count 3
insensitive [{"email":"b@x.io"}]
startsWith [{"id":1}]
nullname [{"email":"c@x.io"}]
hasTag [{"email":"a@x.io"}]
json [{"email":"a@x.io"}]
enum [{"email":"b@x.io","role":"ADMIN"}]
orderPage [{"email":"b@x.io"},{"email":"c@x.io"}]
cursor [{"title":"two"}]
relFilter [{"email":"a@x.io"}]
relNone [{"email":"b@x.io"},{"email":"c@x.io"}]
countRel [{"email":"a@x.io","_count":{"posts":2}},{"email":"b@x.io","_count":{"posts":0}},{"email":"c@x.io","_count":{"posts":0}}]
agg {"_sum":{"views":3},"_avg":{"views":1.5},"_max":{"title":"two"},"_count":2}
groupBy [{"_count":{"_all":1},"published":false},{"_count":{"_all":1},"published":true}]
upsert {"email":"c@x.io","name":"Cy","balance":"1.25"}
updateMany {"count":1}
m2m [{"id":1,"name":"c1","posts":[{"title":"one"}]},{"id":2,"name":"c2","posts":[{"title":"one"}]}]
bytesBig {"avatar":{"0":0,"1":1,"2":255},"big":"9007199254740993n","balance":"12.5","tags":["x","y"],"meta":{"k":[1,2],"s":"v"}}
unique "P2002 {\"modelName\":\"User\",\"target\":[\"email\"]}"
fk "P2003"
txRoll "roll"
afterRoll {"name":"bob"}
batch [3,2]
raw [{"two":2,"st":"st","ok":true}]
rawExec 1
deleteCascade {"email":"a@x.io"}
afterDelete [0,0]
decimal ["1.25"]
EXPECTED

cd "$A" || exit 1
export DATABASE_URL="postgresql://app:app-pw@127.0.0.1:$P/shop?sslmode=disable" HOME="$T" PRISMA_HIDE_UPDATE_MESSAGE=1
pr() { node_modules/.bin/prisma "$@" 2>&1; }

has "$(pr migrate dev --name init --skip-seed)" "Your database is now in sync with your schema" "migrate dev creates the database and applies the first migration"
has "$(cat prisma/migrations/*_init/migration.sql)" 'CREATE TABLE "_CategoryToPost"' "the migration holds the implicit many-to-many table"
has "$(pr migrate status)" "Database schema is up to date" "migrate status: up to date"
pull=$(pr db pull --print)
has "$pull" "^  tags +String\[\]$" "db pull reads the columns back: String[]"
has "$pull" "^  balance +Decimal +@default\(0\) @db.Decimal\(12, 2\)$" "db pull reads Decimal(12, 2) with its default"
has "$pull" 'categories Category\[\] @relation\("CategoryToPost"\)' "db pull finds the implicit many-to-many relation"
has "$pull" "^enum Role \{$" "db pull finds the enum"
has "$(pr migrate diff --from-schema-datasource prisma/schema.prisma --to-schema-datamodel prisma/schema.prisma --script)" "This is an empty migration" "migrate diff: the database is what the schema says"
got=$(node test.mjs 2>&1)
TOTAL=$((TOTAL+1))
if [ "$got" = "$(cat expected.txt)" ]; then PASS=$((PASS+1)); echo "  PASS: the client's 29 queries answer as Postgres 18.7's"
else FAIL=$((FAIL+1)); echo "  FAIL [the client's queries]:"; diff expected.txt <(echo "$got") | sed 's/^/    /' | head -30; fi

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
