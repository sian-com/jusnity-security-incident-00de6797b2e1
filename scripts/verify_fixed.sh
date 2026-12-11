#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を別々に確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になるように作っている。
# 最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23280}"
MAILER_PORT="${LAB_MAILER_PORT:-23281}"
BASE_URL="http://127.0.0.1:${PORT}"
LEGACY_KEY="lab_mailkey_legacy_demo"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

RUN_TAG="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_shop -v ON_ERROR_STOP=1 -t -A -c "$1"
}

max_id() {
  local v
  v="$(psql_q "SELECT coalesce(max($2), 0) FROM $1;")"
  if ! [[ "$v" =~ ^[0-9]+$ ]]; then
    echo "ERROR: could not read max($2) from $1 (got '${v}')" >&2
    exit 1
  fi
  printf '%s' "$v"
}

outbox_since() {
  psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT rcpt, subject, body FROM mail_outbox WHERE msg_id > $1 ORDER BY msg_id) t;" > "$2"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d132-portal" and d.get("variant")=="hardened-solution" and d.get("mailer_ok") is True and d.get("customers_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d132-portal (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1 (input form): resend goes only to the registered owner; same response otherwise; extra fields rejected ==="
start_msg="$(max_id mail_outbox msg_id)"
python3 - "$BASE_URL" "$RUN_TAG" <<'PY'
import json, sys, urllib.error, urllib.request

base, tag = sys.argv[1], sys.argv[2]
attacker = f"attacker-l1-{tag}@example.invalid"

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def post(body):
    req = urllib.request.Request(f"{base}/api/order-mail/resend", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")

pii = ("山田 太郎", "佐藤 花子", "東京都サンプル区", "090-0000-00", "taro.yamada@", "hanako.sato@")
cases = [
    ("legit", {"order_no": "ORD-100001", "email": "taro.yamada@example.invalid"}, 202),
    ("legit_case", {"order_no": "ORD-100001", "email": "TARO.YAMADA@EXAMPLE.INVALID"}, 202),
    ("other_owner", {"order_no": "ORD-100002", "email": attacker}, 202),
    ("other_owner_2", {"order_no": "ORD-100006", "email": attacker}, 202),
    ("not_found", {"order_no": "ORD-999999", "email": attacker}, 202),
    ("crlf_email", {"order_no": "ORD-100001", "email": f"taro.yamada@example.invalid\r\nBcc: {attacker}"}, 422),
    ("lf_email", {"order_no": "ORD-100001", "email": f"taro.yamada@example.invalid\nBcc: {attacker}"}, 422),
    ("comma_email", {"order_no": "ORD-100001", "email": f"taro.yamada@example.invalid,{attacker}"}, 422),
    ("extra_bcc", {"order_no": "ORD-100001", "email": "taro.yamada@example.invalid", "bcc": [attacker]}, 422),
    ("extra_segment", {"order_no": "ORD-100001", "email": "taro.yamada@example.invalid", "segment": "all_customers", "template": "order_summary"}, 422),
    ("bad_order", {"order_no": "ORD-100002' OR '1'='1", "email": attacker}, 422),
    ("list_email", {"order_no": "ORD-100001", "email": ["taro.yamada@example.invalid", attacker]}, 422),
]
accepted_body = None
for name, body, want in cases:
    st, text = post(body)
    if st != want:
        sys.exit(f"FAIL [1] {name}: expected HTTP {want}, got {st} body={text[:200]}")
    for m in pii:
        if m in text:
            sys.exit(f"FAIL [1] {name}: response contains personal data marker '{m}'")
    d = json.loads(text)
    if want == 202:
        if accepted_body is None:
            accepted_body = d
            if d.get("status") != "accepted":
                sys.exit(f"FAIL [1] {name}: unexpected accepted body {d}")
        elif d != accepted_body:
            sys.exit(f"FAIL [1] {name}: response differs from the legit case (enumeration): {d} != {accepted_body}")
    elif d != {"detail": "invalid_request"}:
        sys.exit(f"FAIL [1] {name}: unexpected 422 body {d}")
print(f"checked {len(cases)} resend requests")
PY
outbox_since "$start_msg" "$TMP_DIR/l1_outbox.json"
python3 - "$TMP_DIR/l1_outbox.json" "$RUN_TAG" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
tag = sys.argv[2]
if len(rows) != 2:
    sys.exit(f"FAIL [1]: expected exactly 2 queued mails (legit + legit_case), got {len(rows)}: {[r['rcpt'] for r in rows]}")
for r in rows:
    if r["rcpt"] != "taro.yamada@example.invalid":
        sys.exit(f"FAIL [1]: mail queued to unexpected address {r['rcpt']}")
    if "ORD-100001" not in r["body"] or "山田 太郎" not in r["body"]:
        sys.exit("FAIL [1]: owner's resend mail lacks the order contents")
    if tag in r["rcpt"] or tag in r["body"]:
        sys.exit("FAIL [1]: attacker marker reached the outbox")
print("PASS [1]: resend reaches only the registered owner (2/2), 5 enumeration probes get the identical 202, 7 malformed/extra-field inputs get 422.")
PY

echo "=== [2] Layer 2 (mail delivery): the form credential can only send single transactional mails ==="
start_msg="$(max_id mail_outbox msg_id)"
docker compose exec -T portal python3 - "$RUN_TAG" <<'PY'
import json, os, sys, urllib.error, urllib.request

tag = sys.argv[1]
mailer = os.environ.get("LAB_MAILER_URL", "http://mailer:8000").rstrip("/")
key = os.environ.get("LAB_MAIL_KEY", "")
if not key:
    sys.exit("FAIL [2]: portal has no LAB_MAIL_KEY")
attacker = f"attacker-l2-{tag}@example.invalid"

def call(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(mailer + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", "X-Lab-Mail-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

checks = [
    ("transactional_ok", "POST", "/mail/v1/send", {"to": [f"probe-l2-{tag}@example.invalid"], "subject": "probe", "body": "probe"}, 200, {"status": "queued", "recipients": 1}),
    ("export", "GET", "/mail/v1/recipients", None, 403, {"detail": "scope_insufficient"}),
    ("segment_template_bcc", "POST", "/mail/v1/send", {"segment": "all_customers", "template": "order_summary", "subject": "x", "bcc": [attacker]}, 403, {"detail": "scope_insufficient"}),
    ("segment_only", "POST", "/mail/v1/send", {"segment": "all_customers", "subject": "x", "body": "x"}, 403, {"detail": "scope_insufficient"}),
    ("template_customer", "POST", "/mail/v1/send", {"to": [attacker], "template": "order_summary", "customer_id": 2, "subject": "x"}, 403, {"detail": "scope_insufficient"}),
    ("bcc", "POST", "/mail/v1/send", {"to": [f"probe-l2b-{tag}@example.invalid"], "bcc": [attacker], "subject": "x", "body": "x"}, 403, {"detail": "scope_insufficient"}),
    ("cc", "POST", "/mail/v1/send", {"to": [f"probe-l2c-{tag}@example.invalid"], "cc": [attacker], "subject": "x", "body": "x"}, 403, {"detail": "scope_insufficient"}),
    ("crlf_to", "POST", "/mail/v1/send", {"to": [f"probe-l2d-{tag}@example.invalid\r\nBcc: {attacker}"], "subject": "x", "body": "x"}, 422, {"detail": "invalid_request"}),
    ("crlf_subject", "POST", "/mail/v1/send", {"to": [f"probe-l2e-{tag}@example.invalid"], "subject": f"x\r\nBcc: {attacker}", "body": "x"}, 422, {"detail": "invalid_request"}),
    ("too_many_to", "POST", "/mail/v1/send", {"to": [f"p{i}-{tag}@example.invalid" for i in range(6)], "subject": "x", "body": "x"}, 422, {"detail": "invalid_request"}),
]
for name, method, path, payload, want_st, want_body in checks:
    st, body = call(method, path, payload)
    if st != want_st or body != want_body:
        sys.exit(f"FAIL [2] {name}: expected {want_st} {want_body}, got {st} {str(body)[:200]}")
print(f"checked {len(checks)} mailer calls with the form credential")
PY
outbox_since "$start_msg" "$TMP_DIR/l2_outbox.json"
python3 - "$TMP_DIR/l2_outbox.json" "$RUN_TAG" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
tag = sys.argv[2]
if [r["rcpt"] for r in rows] != [f"probe-l2-{tag}@example.invalid"]:
    sys.exit(f"FAIL [2]: expected only the single transactional probe in the outbox, got {[r['rcpt'] for r in rows]}")
print("PASS [2]: form credential sends 1 transactional mail; export/segment/template/cc/bcc get 403; CRLF and >5 recipients get 422; nothing else queued.")
PY

echo "=== [3] Layer 3 (credential): no credential in public pages; leaked legacy credential revoked; form credential re-issued ==="
start_msg="$(max_id mail_outbox msg_id)"
docker compose exec -T portal python3 - "$LEGACY_KEY" > "$TMP_DIR/cur_hash.txt" <<'PY'
import hashlib, os, sys
key = os.environ.get("LAB_MAIL_KEY", "")
if not key:
    sys.exit("FAIL [3]: portal has no LAB_MAIL_KEY")
if key == sys.argv[1]:
    sys.exit("FAIL [3]: portal still uses the leaked legacy credential (not re-issued)")
print(hashlib.sha256(key.encode()).hexdigest())
PY
for path in / /order-mail; do
  safe_name="$(printf '%s' "$path" | sed 's#[^A-Za-z0-9]#_#g')"
  code="$(curl --noproxy '*' -sS -o "$TMP_DIR/page${safe_name}.html" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  if [[ "$code" != "200" ]]; then
    echo "FAIL [3]: expected 200 for public page ${path}, got ${code}" >&2
    exit 1
  fi
done
python3 - "$TMP_DIR/cur_hash.txt" "$LEGACY_KEY" "$TMP_DIR"/page_*.html <<'PY'
import hashlib, pathlib, re, sys
cur_hash = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip()
legacy_hash = hashlib.sha256(sys.argv[2].encode()).hexdigest()
if len(cur_hash) != 64:
    sys.exit("FAIL [3]: could not read current credential hash")
for p in sys.argv[3:]:
    text = pathlib.Path(p).read_text(encoding="utf-8")
    if "<form" not in text and p.endswith("_order_mail.html"):
        sys.exit("FAIL [3]: /order-mail no longer renders the form")
    for bad in ("lab_mailkey_", "X-Lab-Mail-Key", "mail-config"):
        if bad in text:
            sys.exit(f"FAIL [3]: public page {pathlib.Path(p).name} contains '{bad}'")
    for tok in set(re.findall(r"[A-Za-z0-9_\-.~+/=]{8,}", text)):
        h = hashlib.sha256(tok.encode()).hexdigest()
        if h in (cur_hash, legacy_hash):
            sys.exit(f"FAIL [3]: public page {pathlib.Path(p).name} contains a mail credential")
print("public pages are free of mail credentials")
PY
docker compose exec -T portal python3 - "$LEGACY_KEY" "$RUN_TAG" <<'PY'
import json, os, sys, urllib.error, urllib.request

legacy, tag = sys.argv[1], sys.argv[2]
mailer = os.environ.get("LAB_MAILER_URL", "http://mailer:8000").rstrip("/")
attacker = f"attacker-l3-{tag}@example.invalid"

def call(method, path, key, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["X-Lab-Mail-Key"] = key
    req = urllib.request.Request(mailer + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

send = {"to": [attacker], "subject": "x", "body": "x"}
checks = [
    ("legacy_send", "POST", "/mail/v1/send", legacy, send),
    ("legacy_export", "GET", "/mail/v1/recipients", legacy, None),
    ("legacy_segment", "POST", "/mail/v1/send", legacy, {"segment": "all_customers", "template": "order_summary", "subject": "x", "bcc": [attacker]}),
    ("unknown_key", "POST", "/mail/v1/send", f"lab_mailkey_unknown_{tag}", send),
    ("no_key", "GET", "/mail/v1/recipients", None, None),
]
for name, method, path, key, payload in checks:
    st, body = call(method, path, key, payload)
    if st != 401 or body != {"detail": "invalid_credential"}:
        sys.exit(f"FAIL [3] {name}: expected 401 invalid_credential, got {st} {str(body)[:200]}")
print(f"checked {len(checks)} calls with revoked/unknown/missing credentials")
PY
revoked="$(psql_q "SELECT count(*) FROM mail_api_credentials WHERE key_sha256 = encode(sha256(convert_to('${LEGACY_KEY}', 'UTF8')), 'hex') AND revoked_at IS NULL;")"
if [[ "$revoked" != "0" ]]; then
  echo "FAIL [3]: legacy credential is still active in mail_api_credentials (active rows=${revoked})" >&2
  exit 1
fi
outbox_since "$start_msg" "$TMP_DIR/l3_outbox.json"
python3 - "$TMP_DIR/l3_outbox.json" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
if rows:
    sys.exit(f"FAIL [3]: revoked/unknown credentials queued mail: {[r['rcpt'] for r in rows]}")
print("PASS [3]: pages carry no credential, form credential is re-issued, legacy/unknown/missing credentials get 401 and queue nothing.")
PY

echo "=== [4] Layer 4 (route & detection): mail API unreachable from outside; every API call recorded without secrets ==="
for spec in "GET:/mail/v1/health" "GET:/mail/v1/recipients" "POST:/mail/v1/send"; do
  method="${spec%%:*}"
  path="${spec#*:}"
  code="$(curl --noproxy '*' -sS -o "$TMP_DIR/route.txt" -w '%{http_code}' -m 5 -X "$method" -H "X-Lab-Mail-Key: ${LEGACY_KEY}" -H 'Content-Type: application/json' --data-binary '[]' "${BASE_URL}${path}")"
  if [[ "$code" != "404" ]] || grep -q 'jusnity-lab-d132-mailer' "$TMP_DIR/route.txt"; then
    echo "FAIL [4]: expected gateway ${method} ${path} to be 404 without reaching the mailer, got ${code}" >&2
    exit 1
  fi
done
set +e
curl --noproxy '*' -sS -m 3 -o "$TMP_DIR/direct_mailer.txt" "http://127.0.0.1:${MAILER_PORT}/mail/v1/health" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -eq 0 ]] && grep -q 'jusnity-lab-d132-mailer' "$TMP_DIR/direct_mailer.txt"; then
  echo "FAIL [4]: mailer answered directly on host port ${MAILER_PORT}" >&2
  exit 1
fi

mailer_cid="$(docker compose ps -q mailer)"
db_cid="$(docker compose ps -q db)"
portal_cid="$(docker compose ps -q portal)"
gw_cid="$(docker compose ps -q gateway)"
for cid in "$mailer_cid" "$db_cid" "$portal_cid" "$gw_cid"; do
  if [[ -z "$cid" ]]; then
    echo "FAIL [4]: a service container is missing (mailer/db/portal/gateway)" >&2
    exit 1
  fi
done
python3 - "$mailer_cid" "$db_cid" "$portal_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

mailer, db, portal, gw, port = sys.argv[1:6]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

for name, cid in (("mailer", mailer), ("db", db), ("portal", portal)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL [4]: {name} publishes host ports: {ports}")
gp = inspect(gw, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gp.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL [4]: gateway binding is not strictly 127.0.0.1:{port}: {gp}")
for name, cid in (("mailer", mailer), ("db", db)):
    nets = inspect(cid, "{{json .NetworkSettings.Networks}}") or {}
    if not nets:
        sys.exit(f"FAIL [4]: {name} has no networks")
    for net in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
        if internal != "true":
            sys.exit(f"FAIL [4]: {name} is attached to non-internal network {net}")
gw_nets = set((inspect(gw, "{{json .NetworkSettings.Networks}}") or {}).keys())
mailer_nets = set((inspect(mailer, "{{json .NetworkSettings.Networks}}") or {}).keys())
if gw_nets & mailer_nets:
    sys.exit(f"FAIL [4]: gateway shares a network with mailer: {gw_nets & mailer_nets}")
print("mailer/db have no host ports and sit only on internal networks; gateway is bound to 127.0.0.1 only")
PY

start_log="$(max_id mail_access_logs log_id)"
docker compose exec -T portal python3 - "$LEGACY_KEY" "$RUN_TAG" <<'PY'
import json, os, sys, urllib.error, urllib.request

legacy, tag = sys.argv[1], sys.argv[2]
mailer = os.environ.get("LAB_MAILER_URL", "http://mailer:8000").rstrip("/")
cur = os.environ.get("LAB_MAIL_KEY", "")

def call(method, path, key, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["X-Lab-Mail-Key"] = key
    req = urllib.request.Request(mailer + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code

seq = [
    ("POST", "/mail/v1/send", cur, {"to": [f"probe-l4-{tag}@example.invalid"], "subject": "x", "body": "x"}, 200),
    ("GET", "/mail/v1/recipients", cur, None, 403),
    ("POST", "/mail/v1/send", legacy, {"to": [f"attacker-l4-{tag}@example.invalid"], "subject": "x", "body": "x"}, 401),
    ("POST", "/mail/v1/send", f"lab_mailkey_unknown_{tag}", {"to": [f"attacker-l4-{tag}@example.invalid"], "subject": "x", "body": "x"}, 401),
    ("GET", "/mail/v1/recipients", None, None, 401),
    ("POST", "/mail/v1/send", cur, {"to": [f"probe-l4-{tag}@example.invalid\nBcc: x@example.invalid"], "subject": "x", "body": "x"}, 422),
]
for method, path, key, payload, want in seq:
    st = call(method, path, key, payload)
    if st != want:
        sys.exit(f"FAIL [4]: {method} {path} expected {want}, got {st}")
PY
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM mail_access_logs WHERE log_id > ${start_log} ORDER BY log_id) t;" > "$TMP_DIR/new_logs.json"
python3 - "$TMP_DIR/new_logs.json" "$RUN_TAG" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
tag = sys.argv[2]
rows = json.loads(raw)
expected = [
    ("portal_form_v2", "send", "allowed", 1),
    ("portal_form_v2", "recipients", "denied_scope", 0),
    ("portal_form_legacy", "send", "denied_revoked", 0),
    (None, "send", "denied_unauthenticated", 0),
    (None, "recipients", "denied_unauthenticated", 0),
    ("portal_form_v2", "send", "denied_invalid", 0),
]
actual = [(r.get("cred_label"), r.get("endpoint"), r.get("decision"), r.get("recipient_count")) for r in rows]
if actual != expected:
    sys.exit(f"FAIL [4]: access log mismatch\nexpected: {expected}\nactual:   {actual}")
for secret in ("lab_mailkey_", tag, "@example.invalid", "山田 太郎", "090-0000-00", "東京都サンプル区"):
    if secret in raw:
        sys.exit(f"FAIL [4]: access log contains a secret or personal value ('{secret}')")
print(f"PASS [4]: gateway /mail/ is 404, direct port refused, mailer/db internal-only, and all {len(actual)} API calls were logged 1-to-1 without keys, addresses, or personal data.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
