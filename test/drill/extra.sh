#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
work="$(mktemp -d)"
api="http://127.0.0.1:8088/api/v1"
base_image="${IMAGE_REGISTRY:-docker.io/library}/debian:trixie-slim"
files=(-f compose.yaml)
compose() { docker compose "${files[@]}" "$@"; }
py() { if command -v python3 >/dev/null 2>&1; then python3 "$@"; else python "$@"; fi; }
old_binary="${XERONMX_OLD_BINARY:-$(cd ../.. && pwd)/bin/xeronmx-old}"
new_binary="$(cd ../.. && pwd)/bin/xeronmx"

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'DRILL FAILED: %s\n' "$*" >&2; compose logs --tail 80 >&2 || true; exit 1; }

drop_restore() {
  [ -d "$work/restore" ] || return 0
  docker run --rm -v "$work":/w "$base_image" rm -rf /w/restore >/dev/null 2>&1 || true
}

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  drop_restore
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

call() {
  local method="$1" path="$2" body="${3:-}"
  curl -sf -X "$method" -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
    ${body:+-d "$body"} "$api$path"
}
primary_state() { call GET /domains | py -c 'import json,sys; print(json.load(sys.stdin)["domains"][0]["primary"]["is_up"])'; }
pending() { call GET /status | py -c 'import json,sys; print(json.load(sys.stdin)["queue"]["pending"])'; }
export -f call primary_state pending py

bootstrap() {
  wait_for "the XeronMX API" 60 curl -sf "$api/setup"
  local password="drill-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  curl -sf -c "$work/jar" -H "Content-Type: application/json" \
    -d "{\"email\":\"admin@example.test\",\"password\":\"$password\"}" "$api/setup" >/dev/null
  token="$(curl -sf -b "$work/jar" -H "Content-Type: application/json" -d '{"name":"drill","role":"admin"}' \
    "$api/tokens" | py -c 'import json,sys; print(json.load(sys.stdin)["secret"])')"
  export api token
  call POST /domains '{"name":"example.test","primary_host":"mailhost","primary_port":25,"primary_tls":"none"}' >/dev/null
  wait_for "the primary to be seen up" 30 bash -c '[ "$(primary_state)" = True ]'
}

send() {
  local i="$1"
  head -c 2000 /dev/urandom | base64 > "$work/body-$i"
  swaks --silent 2 --server 127.0.0.1 --port 2525 --from "sender$i@elsewhere.test" --to alice@example.test \
    --header "Subject: drill-$i" --body "@$work/body-$i"
}

hold() {
  local n="$1"
  compose stop mailhost
  wait_for "the primary to be seen down" 30 bash -c '[ "$(primary_state)" = False ]'
  for i in $(seq -w 1 "$n"); do send "$i" || fail "message $i was refused"; done
  [ "$(pending)" = "$n" ] || fail "expected $n held messages, found $(pending)"
}

deliver_and_check() {
  local n="$1"
  compose start mailhost
  wait_for "the queue to drain" 120 bash -c '[ "$(pending)" = 0 ]'
  compose exec -T mailhost sh -c 'for f in /home/alice/Maildir/new/*; do printf "%s\0" "$f"; cat "$f"; printf "\0"; done' > "$work/mailbox"
  py - "$work" "$n" <<'PY'
import email, os, sys
from email import policy
work, n = sys.argv[1], int(sys.argv[2])
raw = open(os.path.join(work, "mailbox"), "rb").read().split(b"\0")
msgs = [email.message_from_bytes(raw[i + 1], policy=policy.compat32) for i in range(0, len(raw) - 1, 2)]
seen = {}
for m in msgs:
    seen.setdefault(m["Subject"], []).append(m)
problems = []
for i in range(1, n + 1):
    subject = "drill-%02d" % i
    if subject not in seen:
        problems.append(subject + " is missing")
        continue
    want = open(os.path.join(work, "body-%02d" % i), "rb").read().replace(b"\n", b"\r\n").strip()
    got = seen[subject][0].get_payload(decode=True).replace(b"\n", b"\r\n").strip()
    if got != want:
        problems.append(subject + " arrived altered")
dups = sum(len(v) - 1 for v in seen.values())
print("delivered %d, distinct %d, duplicates %d" % (len(msgs), len(seen), dups))
if dups:
    problems.append("%d duplicate(s)" % dups)
if problems:
    print("\n".join(problems))
    sys.exit(1)
PY
}

reset_stack() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"/*
}

scenario_disk_full() {
  step "disk full: a 96 MB spool with a 48 MB floor"
  files=(-f compose.yaml -f compose.disk.yaml)
  compose up -d --build --quiet-pull
  bootstrap
  compose exec -T xeronmx sh -c 'dd if=/dev/zero of=/var/lib/xeronmx/filler bs=1M count=60 status=none'
  if send 01 >"$work/refused" 2>&1; then fail "mail was accepted with the spool nearly full"; fi
  grep -q "452" "$work/refused" || { cat "$work/refused"; fail "the refusal was not a 452"; }
  echo "refused with 452 while the disk was full"
  compose exec -T xeronmx rm -f /var/lib/xeronmx/filler
  send 01 || fail "mail is still refused once space was freed"
  wait_for "the message to be delivered" 60 bash -c '[ "$(pending)" = 0 ]'
  echo "accepted and delivered once space was freed"
  reset_stack
  files=(-f compose.yaml)
}

scenario_upgrade() {
  step "upgrade: hold mail with the previous release, restart on this build"
  [ -f "$old_binary" ] || fail "no previous release at $old_binary: build it with make drill-extra, or set XERONMX_OLD_BINARY"
  XERONMX_BINARY="$old_binary" compose up -d --build --quiet-pull
  bootstrap
  hold 12
  compose stop xeronmx
  XERONMX_BINARY="$new_binary" compose up -d xeronmx
  wait_for "the upgraded API" 60 curl -sf "$api/setup"
  [ "$(pending)" = 12 ] || fail "the upgrade lost messages: $(pending) held"
  deliver_and_check 12
  reset_stack
}

scenario_restore() {
  step "restore: snapshot, spool and master.key on a fresh volume"
  XERONMX_BACKUP_ENABLED=true XERONMX_BACKUP_INTERVAL=3s compose up -d --build --quiet-pull
  bootstrap
  hold 10
  sleep 5
  compose stop xeronmx
  docker run --rm -v xeronmx-drill_spool:/data -v "$work":/out "$base_image" sh -c '
    set -e
    snap="$(ls -1 /data/backups/xeronmx-*.db | sort | tail -n 1)"
    mkdir -p /out/restore
    cp "$snap" /out/restore/xeronmx.db
    cp -a /data/spool /out/restore/spool
    cp -a /data/master.key /out/restore/master.key'
  compose down -v
  compose create
  docker run --rm -v xeronmx-drill_spool:/data -v "$work/restore":/in "$base_image" sh -c 'cp -a /in/. /data/'
  drop_restore
  compose start
  wait_for "the restored API" 60 curl -sf "$api/setup"
  [ "$(pending)" = 10 ] || fail "the restore lost messages: $(pending) held"
  deliver_and_check 10
  reset_stack
}

code_of() {
  swaks --server 127.0.0.1 --port 2525 --from "probe@elsewhere.test" --to "$1" --quit-after RCPT 2>&1 \
    | awk '/RCPT TO/ {seen=1; next} seen && /^ *<[-*]/ {match($0, /[0-9][0-9][0-9]/); print substr($0, RSTART, 3); exit}'
}

field() { py -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

scenario_features() {
  step "features against a real Postfix: callouts, outage-only mode, outage report, bulk"
  compose up -d --build --quiet-pull
  bootstrap
  local id
  id="$(call GET /domains | field 'd["domains"][0]["id"]')"

  call PATCH "/domains/$id" '{"verify_recipients":true}' >/dev/null
  [ "$(code_of ghost@example.test)" = 550 ] || fail "an address Postfix does not know was not refused"
  [ "$(code_of alice@example.test)" = 250 ] || fail "a real address was refused"
  [ "$(call GET "/domains/$id" | field 'd["recipient_checks"]["invalid"]')" = 1 ] || fail "the refusal was not cached"
  echo "callouts: unknown refused with 550, known accepted, answers cached"

  call PATCH "/domains/$id" '{"accept_mode":"outage","verify_recipients":false}' >/dev/null
  [ "$(code_of alice@example.test)" = 451 ] || fail "an outage-only domain accepted mail while its primary was up"
  compose stop mailhost
  sleep 3
  [ "$(code_of alice@example.test)" = 250 ] || fail "an outage-only domain refused mail once its primary was down"
  echo "outage-only: 451 while the primary is up, accepted at once when it is not"

  for i in 01 02 03; do send "$i" || fail "message $i was refused during the outage"; done
  send 04 || true
  call PATCH "/domains/$id" '{"accept_mode":"always"}' >/dev/null
  [ "$(call GET '/queue?q=sender04' | field 'd["total"]')" = 1 ] || fail "search did not find the message"
  [ "$(call POST /queue/bulk '{"action":"delete","filter":{"q":"sender04"}}' | field 'd["done"]')" = 1 ] \
    || fail "bulk delete did not remove the message"
  echo "queue search and bulk delete"

  deliver_and_check 3
  wait_for "the outage report" 120 bash -c '[ "$(call GET "/events?limit=200" | py -c "import json,sys; print(sum(e[\"type\"]==\"outage_report\" for e in json.load(sys.stdin)[\"events\"]))")" -ge 1 ]'
  call GET "/events?limit=200" | py -c '
import json, sys
r = [e for e in json.load(sys.stdin)["events"] if e["type"] == "outage_report"][0]["data"]
print("outage report: down %ss, held %s, delivered %s" % (r["duration_seconds"], r["held"], r["delivered"]))
assert r["held"] == 3 and r["delivered"] == 3, r'
  [ "$(call GET "/domains/$id/outages" | field 'd["availability"]["outages"]')" -ge 1 ] || fail "no outage in the history"
  reset_stack
}

for s in ${DRILL_SCENARIOS:-disk_full upgrade restore features}; do
  "scenario_$s"
done
printf '\nEXTRA DRILLS PASSED\n'
