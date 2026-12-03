#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
#
# A Django 5.2 app as its user runs it against the engine: makemigrations and migrate of a polls app with the field
# kinds Django's backend has its own SQL for, migrate again with nothing to do, makemigrations --check with no
# drift, inspectdb reading the tables back, and manage.py test, whose test database is created and dropped.
#
# What it catches:
#   * a migration Django's schema editor writes that the engine refuses (ALTER, deferred constraints, indexes)
#   * introspection that reads a table back otherwise than it was made (drift on the second makemigrations)
#   * an ORM query the engine answers wrongly: the app's tests compare each answer

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${PYTHON:-python3}
"$PY" -c 'import django, psycopg; assert django.VERSION[:2] == (5, 2)' 2>/dev/null ||
    { echo "  SKIP: Django 5.2 and psycopg are required (PYTHON= picks the interpreter)"; exit 0; }

daemon_isolate sqldb_orm_django
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1985))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
has() { TOTAL=$((TOTAL+1))
        if grep -qE -- "$2" <<<"$1"; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]:"; tail -15 <<<"$1" | sed 's/^/    /'; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a Django 5.2 app's migrations and tests against the engine ==="

sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P"

A="$T/site"
mkdir -p "$A/polls/migrations"
touch "$A/polls/__init__.py" "$A/polls/migrations/__init__.py"
cat > "$A/settings.py" <<EOF
SECRET_KEY = "test"
USE_TZ = True
INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.auth", "polls"]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "site", "USER": "app",
                         "PASSWORD": "app-pw", "HOST": "127.0.0.1", "PORT": "$P", "OPTIONS": {"sslmode": "disable"}}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
EOF
cat > "$A/polls/models.py" <<'EOF'
import uuid
from django.db import models

class Question(models.Model):
    text = models.CharField(max_length=200, db_index=True)
    pub_date = models.DateTimeField()
    slug = models.SlugField(unique=True)
    meta = models.JSONField(default=dict)
    token = models.UUIDField(default=uuid.uuid4)
    score = models.DecimalField(max_digits=8, decimal_places=2, default=0)

class Choice(models.Model):
    question = models.ForeignKey(Question, on_delete=models.CASCADE, related_name="choices")
    text = models.CharField(max_length=200)
    votes = models.IntegerField(default=0)
    class Meta:
        constraints = [models.UniqueConstraint(fields=["question", "text"], name="one_text"),
                       models.CheckConstraint(condition=models.Q(votes__gte=0), name="votes_not_negative")]
        indexes = [models.Index(fields=["-votes"], name="by_votes")]

class Tag(models.Model):
    name = models.CharField(max_length=40, unique=True)
    questions = models.ManyToManyField(Question, related_name="tags")
EOF
cat > "$A/polls/tests.py" <<'EOF'
from datetime import datetime, timezone
from decimal import Decimal
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Q, Sum, Max
from django.test import TestCase, TransactionTestCase
from .models import Question, Choice, Tag

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

class Polls(TestCase):
    def setUp(self):
        self.q = Question.objects.create(text="What?", pub_date=T0, slug="what", meta={"k": [1, 2]}, score=Decimal("1.50"))
        Choice.objects.bulk_create([Choice(question=self.q, text=t, votes=v) for t, v in (("a", 3), ("b", 5), ("c", 0))])
        Tag.objects.create(name="x").questions.add(self.q)

    def test_queries(self):
        self.assertEqual(list(self.q.choices.order_by("-votes").values_list("text", flat=True)), ["b", "a", "c"])
        self.assertEqual(Question.objects.annotate(n=Count("choices"), s=Sum("choices__votes")).values_list("n", "s").get(), (3, 8))
        Choice.objects.filter(text="a").update(votes=F("votes") + 10)
        self.assertEqual(Choice.objects.aggregate(m=Max("votes"))["m"], 13)
        self.assertEqual(Question.objects.filter(meta__k__contains=[2]).count(), 1)
        self.assertEqual(Question.objects.filter(Q(text__icontains="WHAT") | Q(slug="none")).count(), 1)
        self.assertEqual(Question.objects.get(tags__name="x").pub_date, T0)
        self.assertEqual(Question.objects.get().score, Decimal("1.50"))
        qs = Question.objects.prefetch_related("choices", "tags")
        self.assertEqual([len(q.choices.all()) for q in qs], [3])

    def test_constraints(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            Choice.objects.create(question=self.q, text="a")
        with self.assertRaises(IntegrityError), transaction.atomic():
            Choice.objects.create(question=self.q, text="z", votes=-1)
        self.assertEqual(Choice.objects.count(), 3)
        self.q.delete()
        self.assertEqual(Choice.objects.count(), 0)

class Locking(TransactionTestCase):
    def test_select_for_update_and_savepoints(self):
        q = Question.objects.create(text="L", pub_date=T0, slug="l")
        with transaction.atomic():
            Question.objects.select_for_update().get(pk=q.pk)
            try:
                with transaction.atomic():
                    Choice.objects.create(question=q, text="in")
                    raise ValueError
            except ValueError:
                pass
            Choice.objects.create(question=q, text="kept")
        self.assertEqual(list(Choice.objects.values_list("text", flat=True)), ["kept"])
EOF

cd "$A" || exit 1
export DJANGO_SETTINGS_MODULE=settings PYTHONPATH="$A"
"$PY" -c "import psycopg; psycopg.connect(\"host=127.0.0.1 port=$P user=app password=app-pw dbname=postgres sslmode=disable\", autocommit=True).execute(\"CREATE DATABASE site\")" || { echo "  FAIL: CREATE DATABASE site"; exit 1; }
manage() { "$PY" -W ignore -c 'import sys, django; from django.core.management import execute_from_command_line; execute_from_command_line(["manage.py"] + sys.argv[1:])' "$@" 2>&1; }

has "$(manage makemigrations polls)" "Create model Tag" "makemigrations writes the polls app's first migration"
has "$(manage migrate)" "Applying polls.0001_initial\.\.\. OK" "migrate applies contenttypes, auth and polls"
has "$(manage migrate)" "No migrations to apply" "migrate a second time has nothing to do"
out=$(manage makemigrations --check --dry-run); ok "$?" "0" "makemigrations --check finds no drift: introspection reads back what was made"
has "$out" "No changes detected" "makemigrations says no changes"
has "$(manage inspectdb polls_choice)" "votes = models.IntegerField\(\)" "inspectdb reads polls_choice back"
out=$(manage test polls --noinput -v 1)
has "$out" "Ran 3 tests" "manage.py test runs the app's three tests"
has "$out" "^OK$" "the app's tests pass"
has "$(manage sqlmigrate polls 0001)" "CREATE TABLE \"polls_question\"" "sqlmigrate prints the migration's SQL"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
