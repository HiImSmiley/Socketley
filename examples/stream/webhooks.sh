#!/bin/sh
# Webhooks into topics, each checked as its sender signs: Stripe, GitHub, Shopify and a Standard Webhooks sender.
# The endpoint is https://events.example.com/~in/<topic>, through the entrance of --domain events.example.com.
socketley events topic create stripe --partitions 1 --keep 90d --config inbox=hmac --config inbox.header=Stripe-Signature \
    --config inbox.fields=t,v1 --config inbox.secret="$STRIPE_SIGNING_SECRET"
socketley events topic create github --partitions 1 --config inbox=hmac --config inbox.header=X-Hub-Signature-256 \
    --config inbox.prefix=sha256= --config inbox.secret="$GITHUB_SECRET" --config inbox.key-header=X-GitHub-Delivery
socketley events topic create shopify --partitions 1 --config inbox=hmac --config inbox.header=X-Shopify-Hmac-Sha256 \
    --config inbox.encoding=base64 --config inbox.secret="$SHOPIFY_SECRET"
socketley events topic create svix --partitions 1 --config inbox=standard --config inbox.secret="$WHSEC"
