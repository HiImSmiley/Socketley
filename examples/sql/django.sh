#!/usr/bin/env bash
# A Django project against the runtime: Django's own Postgres backend, migrations, the admin's tables, a query.
#
#   bash django.sh       needs python3 with django and psycopg (pip install django 'psycopg[binary]'); run start.sh first
set -euo pipefail

export PGPASSWORD=change-me
psql -X "host=127.0.0.1 port=5432 user=alice dbname=postgres" -c "CREATE DATABASE storefront"

W=$(mktemp -d)
cd "$W"
django-admin startproject storefront .
python3 manage.py startapp shop
cat >> storefront/settings.py <<'PY'
INSTALLED_APPS += ["shop"]
# Nothing here is socketley's own: it is the settings a Postgres database takes.
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": "storefront", "USER": "alice",
                         "PASSWORD": "change-me", "HOST": "127.0.0.1", "PORT": "5432"}}
PY
cat > shop/models.py <<'PY'
from django.db import models

class Product(models.Model):
    name = models.CharField(max_length=100, unique=True)
    price = models.DecimalField(max_digits=10, decimal_places=2)
    tags = models.JSONField(default=list)
    added = models.DateTimeField(auto_now_add=True)
PY
python3 manage.py makemigrations shop
python3 manage.py migrate
python3 manage.py shell -c "
from shop.models import Product
Product.objects.create(name='Lamp', price='39.90', tags=['light'])
print(Product.objects.filter(tags__contains=['light']).values_list('name', flat=True))"
echo "project in $W; python3 manage.py runserver serves it"
