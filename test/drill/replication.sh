#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
work="$(mktemp -d)"
compose() { docker compose -f compose.replication.yaml "$@"; }

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'REPLICATION DRILL FAILED: %s\n' "$*" >&2; compose logs --tail 60 node-a node-b >&2 || true; exit 1; }

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

wait_for() {
  local what="$1" tries="$2"
  shift 2
  for _ in $(seq 1 "$tries"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out waiting for $what"
}

api_a="http://127.0.0.1:8601/api/v1"
api_b="http://127.0.0.1:8602/api/v1"

call() {
  local base="$1" token="$2" method="$3" path="$4" body="${5:-}"
  curl -sf -X "$method" -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
    ${body:+-d "$body"} "$base$path"
}

json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

setup_node() {
  local base="$1" jar="$work/jar-$2" password
  password="drill-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  curl -sf -c "$jar" -H "Content-Type: application/json" \
    -d "{\"email\":\"admin@example.test\",\"password\":\"$password\"}" "$base/setup" >/dev/null
  local token
  token="$(curl -sf -b "$jar" -H "Content-Type: application/json" -d '{"name":"drill","role":"admin"}' \
    "$base/tokens" | json 'd["secret"]')"
  call "$base" "$token" POST /domains '{"name":"example.test","primary_host":"mailhost","primary_port":25,"primary_tls":"none"}' >/dev/null
  printf '%s' "$token"
}

delivered() { compose exec -T mailhost sh -c 'ls /home/alice/Maildir/new 2>/dev/null | wc -l' | tr -d ' \r'; }
pending() { call "$1" "$2" GET /status | json 'd["queue"]["pending"]'; }
primary_up() { call "$1" "$2" GET /domains | json 'd["domains"][0]["primary"]["is_up"]'; }
replication() { call "$1" "$2" GET /cluster/replication; }
holding_for_a() { replication "$api_b" "$token_b" | json 'sum(h["messages"] for h in d["holding"] if h["node"]=="node-a")'; }
replicated_on_a() { replication "$api_a" "$token_a" | json 'd["own"]["replicated"]'; }

send() {
  local port="$1" n="$2" tag="$3"
  for i in $(seq 1 "$n"); do
    swaks --silent 2 --server 127.0.0.1 --port "$port" --from "sender@elsewhere.test" --to alice@example.test \
      --header "Subject: $tag $i" --body "replication drill $tag $i" >/dev/null || fail "node on port $port refused $tag $i"
  done
}

step "start the primary and two replicating nodes"
compose up -d --build --quiet-pull
wait_for "node-a" 60 curl -sf "$api_a/setup"
wait_for "node-b" 60 curl -sf "$api_b/setup"
token_a="$(setup_node "$api_a" a)"
token_b="$(setup_node "$api_b" b)"
export -f call json pending primary_up replication holding_for_a replicated_on_a delivered compose
export api_a api_b token_a token_b
wait_for "the nodes to see each other" 30 bash -c \
  '[ "$(call "$api_a" "$token_a" GET /cluster | json "sum(1 for n in d[\"nodes\"] if n[\"healthy\"])")" = 2 ]'

step "take the primary down and send 5 messages to node-a"
compose stop mailhost
wait_for "node-a to see the primary down" 30 bash -c '[ "$(primary_up "$api_a" "$token_a")" = False ]'
wait_for "node-b to see the primary down" 30 bash -c '[ "$(primary_up "$api_b" "$token_b")" = False ]'
send 2601 5 first
[ "$(replicated_on_a)" = 5 ] || fail "node-a reports $(replicated_on_a) replicated messages, not 5"
[ "$(holding_for_a)" = 5 ] || fail "node-b holds $(holding_for_a) copies for node-a, not 5"
[ "$(pending "$api_b" "$token_b")" = 0 ] || fail "node-b queued copies instead of holding them aside"

step "kill node-a: node-b must take its mail over"
compose kill node-a >/dev/null
wait_for "node-b to take over" 60 bash -c '[ "$(pending "$api_b" "$token_b")" = 5 ]'
call "$api_b" "$token_b" GET "/events?limit=50" | grep -q replicas_taken_over || fail "no takeover event on node-b"

step "bring the primary back: node-b delivers node-a's mail"
compose start mailhost
wait_for "the 5 messages to arrive" 60 bash -c '[ "$(delivered)" = 5 ]'

step "restart node-a with the primary up: it must not send them again"
compose start node-a
wait_for "node-a" 60 curl -sf "$api_a/setup"
wait_for "node-a to hand the mail over" 30 bash -c '[ "$(pending "$api_a" "$token_a")" = 0 ]'
sleep 8
[ "$(delivered)" = 5 ] || fail "$(delivered) messages arrived; node-a delivered the taken-over mail again"
call "$api_a" "$token_a" GET "/events?limit=50" | grep -q mail_handed_over || fail "no hand-over event on node-a"

step "normal path: copies are dropped once node-a delivers"
wait_for "the nodes to see each other again" 30 bash -c \
  '[ "$(call "$api_a" "$token_a" GET /cluster | json "sum(1 for n in d[\"nodes\"] if n[\"healthy\"])")" = 2 ]'
compose stop mailhost
wait_for "node-a to see the primary down" 30 bash -c '[ "$(primary_up "$api_a" "$token_a")" = False ]'
send 2601 3 second
[ "$(holding_for_a)" = 3 ] || fail "node-b holds $(holding_for_a) copies for node-a, not 3"
compose start mailhost
wait_for "the 3 new messages to arrive" 60 bash -c '[ "$(delivered)" = 8 ]'
wait_for "node-b to drop the copies" 30 bash -c '[ "$(holding_for_a)" = 0 ]'
[ "$(pending "$api_b" "$token_b")" = 0 ] || fail "node-b delivered or queued copies on the normal path"

printf '\nREPLICATION DRILL PASSED\n'
