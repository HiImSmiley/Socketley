#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# A Rails 8.0 app as its user builds it against the engine: rails new, two scaffolds, a migration with an array
# column, a descending index, a check constraint, an enum, a column rename and a nullifying foreign key, a rollback
# and the migration again, db/schema.rb dumped back, the scaffolds' own tests, then Active Record queries, each
# answer and the dumped schema compared with Postgres 18's. Needs ruby with rails 8.0 and pg among its gems
# (SQL_RAILS_GEMS names a GEM_HOME holding them); without them the test is skipped.
#
# What it catches:
#   * a migration Active Record writes that the engine refuses (create_enum, change_column_null with a backfill,
#     add_check_constraint, a rollback of them)
#   * a schema dump that differs from Postgres': the adapter's catalog queries answered otherwise
#   * an Active Record query whose answer differs from Postgres'

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "${SQL_RAILS_GEMS:-}" ] && export GEM_HOME="$SQL_RAILS_GEMS" PATH="$SQL_RAILS_GEMS/bin:$PATH"
command -v ruby >/dev/null && ruby -e 'gem "railties", "~> 8.0.0"; gem "pg"' 2>/dev/null ||
    { echo "  SKIP: ruby with rails 8.0 and pg is required (SQL_RAILS_GEMS= names their GEM_HOME)"; exit 0; }

daemon_isolate sqldb_orm_rails
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1988))

PASS=0; FAIL=0; TOTAL=0
has() { TOTAL=$((TOTAL+1))
        if grep -qE -- "$2" <<<"$1"; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]:"; grep -vE '^\s+from ' <<<"$1" | tail -15 | sed 's/^/    /'; fi; }
same() { TOTAL=$((TOTAL+1))
         if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
         else FAIL=$((FAIL+1)); echo "  FAIL [$3]:"; diff <(echo "$2") <(echo "$1") | head -30 | sed 's/^/    /'; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a Rails 8.0 app's migrations, schema dump, tests and queries against the engine ==="

sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P"

export PGHOST=127.0.0.1 PGPORT="$P" PGUSER=app PGPASSWORD=app-pw PGSSLMODE=disable HOME="$T" RAILS_ENV=development
cd "$T" || exit 1
rails new app --minimal --database=postgresql --skip-asset-pipeline --skip-bundle --skip-git --skip-system-test >/dev/null 2>&1 ||
    { echo "  FAIL: rails new"; exit 1; }
cd app || exit 1
printf 'source "https://rubygems.org"\ngem "rails", "~> 8.0.0"\ngem "pg"\n' > Gemfile
# the migrations' timestamps must differ, and they are seconds
bin/rails g scaffold Author name:string:index email:string:uniq born:date bio:text 'rating:decimal{10,2}' active:boolean data:jsonb >/dev/null
sleep 1.1; bin/rails g scaffold Post title:string body:text author:references published_at:datetime views:integer >/dev/null
sleep 1.1; bin/rails g migration AddTagsToPosts >/dev/null
cat > "$(ls db/migrate/*add_tags_to_posts.rb)" <<'R'
class AddTagsToPosts < ActiveRecord::Migration[8.0]
  def change
    add_column :posts, :tags, :string, array: true, default: []
    add_index :posts, :tags
    add_index :posts, [:author_id, :published_at], order: { published_at: :desc }
    add_check_constraint :posts, "views >= 0", name: "views_nonneg"
    create_enum :mood, ["happy", "sad"]
    add_column :authors, :mood, :enum, enum_type: :mood, default: "happy"
    change_column_default :posts, :views, from: nil, to: 0
    change_column_null :posts, :title, false, "untitled"
    rename_column :posts, :body, :content
    add_reference :posts, :editor, foreign_key: { to_table: :authors, on_delete: :nullify }
  end
end
R
# the generated fixtures give the unique email one value twice: as the app's user would, make them unique
sed -i '0,/email: MyString/s//email: one@example.org/; 0,/email: MyString/s//email: two@example.org/' test/fixtures/authors.yml
sed -i '0,/email: @author.email/s//email: "new@example.org"/' test/controllers/authors_controller_test.rb
sed -i 's/body: @post.body/content: @post.content/; s/:body/:content/' test/controllers/posts_controller_test.rb app/controllers/posts_controller.rb
sed -i 's/^  body: /  content: /; s/^  author: one/  author: two/' test/fixtures/posts.yml
sed -i 's/\bbody\b/content/g' app/views/posts/*.erb
# verify_foreign_keys_for_fixtures checks pg_constraint from PL/pgSQL, which the engine does not run
sed -i '$ i\  config.active_record.verify_foreign_keys_for_fixtures = false' config/environments/test.rb

has "$(bin/rails db:create db:migrate 2>&1)" "AddTagsToPosts: migrated" "db:create and db:migrate apply the three migrations"
has "$(bin/rails db:rollback STEP=1 2>&1)" "AddTagsToPosts: reverted" "db:rollback reverts the last migration"
has "$(bin/rails db:migrate 2>&1)" "AddTagsToPosts: migrated" "db:migrate applies it again"
same "$(grep -v '^#' db/schema.rb | grep -v 'define(version')" "$(cat <<'SCHEMA'

  # These are extensions that must be enabled in order to support this database
  enable_extension "pg_catalog.plpgsql"

  # Custom types defined in this database.
  # Note that some types may not work with other database engines. Be careful if changing database.
  create_enum "mood", ["happy", "sad"]

  create_table "authors", force: :cascade do |t|
    t.string "name"
    t.string "email"
    t.date "born"
    t.text "bio"
    t.decimal "rating", precision: 10, scale: 2
    t.boolean "active"
    t.jsonb "data"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.enum "mood", default: "happy", enum_type: "mood"
    t.index ["email"], name: "index_authors_on_email", unique: true
    t.index ["name"], name: "index_authors_on_name"
  end

  create_table "posts", force: :cascade do |t|
    t.string "title", null: false
    t.text "content"
    t.bigint "author_id", null: false
    t.datetime "published_at"
    t.integer "views", default: 0
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "tags", default: [], array: true
    t.bigint "editor_id"
    t.index ["author_id", "published_at"], name: "index_posts_on_author_id_and_published_at", order: { published_at: :desc }
    t.index ["author_id"], name: "index_posts_on_author_id"
    t.index ["editor_id"], name: "index_posts_on_editor_id"
    t.index ["tags"], name: "index_posts_on_tags"
    t.check_constraint "views >= 0", name: "views_nonneg"
  end

  add_foreign_key "posts", "authors"
  add_foreign_key "posts", "authors", column: "editor_id", on_delete: :nullify
end
SCHEMA
)" "db/schema.rb is Postgres 18's"
has "$(bin/rails test 2>&1)" "^14 runs, 22 assertions, 0 failures, 0 errors, 0 skips$" "the scaffolds' 14 tests pass"
cat > q.rb <<'R'
Author.has_many :posts
Post.delete_all; Author.delete_all
p_ = ->(l, v) { puts "#{l} #{v.inspect}" }
a = Author.create!(name: "x", email: "x@example.org", born: Date.new(2000, 1, 1), rating: 4.5, active: true, data: {k: [1, 2]})
b = Author.create!(name: "y", email: "y@example.org")
Post.create!(title: "t", content: "c", author: a, published_at: Time.utc(2026, 1, 2, 3, 4, 5), views: 3, tags: ["a", "b"])
Post.create!(title: "u", author: b, views: 1)
p_.("defaults", [b.reload.mood, Post.find_by(title: "u").tags, Post.find_by(title: "u").views])
p_.("like_or", Author.where("name LIKE ?", "x%").or(Author.where(email: nil)).pluck(:name))
p_.("range", Author.where.not(rating: nil).where(born: Date.new(1990, 1, 1)..Date.new(2010, 1, 1)).pluck(:name, :rating).map { |n, r| [n, r.to_s] })
p_.("having", Author.joins(:posts).group("authors.name").having("count(posts.id) > ?", 0).order("authors.name").count)
p_.("includes", Post.includes(:author).where(authors: {active: true}).references(:authors).map { |x| [x.title, x.author.name] })
p_.("array", Post.where("tags @> ARRAY[?]::varchar[]", ["a"]).pluck(:title))
p_.("jsonb", [Author.where("data->'k' @> '[2]'").pluck(:name), a.reload.data])
p_.("upsert", Author.upsert_all([{name: "x2", email: "x@example.org", created_at: Time.now, updated_at: Time.now}], unique_by: :email).rows.size)
p_.("insert_all", Author.insert_all([{name: "w", email: "w@example.org", created_at: Time.now, updated_at: Time.now}, {name: "w", email: "w@example.org", created_at: Time.now, updated_at: Time.now}]).rows.size)
n = 0; Author.find_each(batch_size: 1) { n += 1 }; p_.("find_each", n)
p_.("update_all", Author.where(id: [a.id, b.id]).update_all(active: false))
Author.transaction do
  Author.lock.find(a.id)
  Author.transaction(requires_new: true) { b.update!(name: "yy"); raise ActiveRecord::Rollback }
end
p_.("savepoint", b.reload.name)
p_.("aggregates", [Post.sum(:views), Post.average(:views).to_s, Post.maximum(:published_at).utc.iso8601])
p_.("subselect", Author.select("authors.name, (SELECT count(*) FROM posts p WHERE p.author_id = authors.id) AS n").order(:name).map { |x| [x.name, x.n] })
p_.("in_select", Author.where(id: Post.select(:author_id)).order(:name).pluck(:name))
p_.("lower", Author.order(Arel.sql("lower(name)")).first.name)
p_.("left_join", Author.left_outer_joins(:posts).where(posts: {id: nil}).pluck(:name))
begin; Post.create!(title: "neg", author: a, views: -1); rescue ActiveRecord::StatementInvalid => e; p_.("check", e.cause.class.name); end
begin; Author.create!(name: "d", email: "w@example.org"); rescue ActiveRecord::RecordNotUnique => e; p_.("unique", e.class.name); end
Post.where(author: a).update_all(editor_id: b.id)
Post.where(author: b).delete_all; b.destroy
p_.("nullify", Post.pluck(:title, :editor_id))
R
same "$(bin/rails runner q.rb 2>&1 | grep -vE '^\s+from ')" "$(cat <<'EXPECTED'
defaults ["happy", [], 1]
like_or ["x"]
range [["x", "4.5"]]
having {"x"=>1, "y"=>1}
includes [["t", "x"]]
array ["t"]
jsonb [["x"], {"k"=>[1, 2]}]
upsert 1
insert_all 1
find_each 3
update_all 2
savepoint "y"
aggregates [4, "2.0", "2026-01-02T03:04:05Z"]
subselect [["w", 0], ["x2", 1], ["y", 1]]
in_select ["x2", "y"]
lower "w"
left_join ["w"]
check "PG::CheckViolation"
unique "ActiveRecord::RecordNotUnique"
nullify [["t", nil]]
EXPECTED
)" "the Active Record queries answer as Postgres 18's"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
