#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層がそれぞれ独立に効いていること・正常な利用が壊れていないことを確かめる。
# セキュリティ上の各修正を1か所ずつ戻すと、その層の検査で止まる（終了コード 1）。
# 127.0.0.1 の手元のラボ以外には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ ! -f docker-compose.yml ]]; then
  echo "ERROR: run this script from the lab's scripts/ directory (docker-compose.yml not found in $(pwd))" >&2
  exit 1
fi
PORT="${LAB_PORT:-18900}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18901}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-member-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-portal-lab" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d member_portal -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read access_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: object-level authorization on /api/members/{member_no} ==="
python3 - "$BASE_URL" <<'PY'
import json, sys, urllib.error, urllib.request

base = sys.argv[1]
PII = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太", "伊藤 彩",
       "@example.invalid", "090-0000-000", "サンプル町", "PC-0000-000", "demo_hash_not_real")
SELF_KEYS = {"member_no", "full_name", "nickname", "birth_date", "gender", "occupation",
             "email", "phone", "postal_code", "address", "point_card_no", "member_status"}

def get(path, token=None):
    req = urllib.request.Request(base + path)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8")

# 正常系：本人は自分の登録情報を取得できる（パスワードのハッシュ値は含まない）
for tok, no, name in (("tok_member_taro", 100001, "山田 太郎"), ("tok_member_hanako", 100002, "佐藤 花子")):
    st, hdr, body = get(f"/api/members/{no}", tok)
    if st != 200:
        sys.exit(f"FAIL: self lookup {tok}->{no} expected 200, got {st}")
    obj = json.loads(body)
    if obj.get("member_no") != no or obj.get("full_name") != name:
        sys.exit(f"FAIL: self lookup {tok}->{no} returned wrong record")
    if set(obj.keys()) != SELF_KEYS:
        sys.exit(f"FAIL: self lookup keys {sorted(obj.keys())} != {sorted(SELF_KEYS)}")
    if "password_hash" in body or "demo_hash_not_real" in body:
        sys.exit("FAIL: password hash leaked in self lookup")
    if "no-store" not in (hdr.get("Cache-Control") or "").lower():
        sys.exit("FAIL: self lookup is missing Cache-Control: no-store")

# 拒否：他人・退会者・存在しない番号・形式の誤り・会員でない役割は同じ 403、未認証と無効トークンは 401
cases = [
    ("tok_member_taro", 100002, 403, {"detail": "forbidden"}),
    ("tok_member_hanako", 100001, 403, {"detail": "forbidden"}),
    ("tok_member_taro", 100006, 403, {"detail": "forbidden"}),
    ("tok_member_taro", 999999, 403, {"detail": "forbidden"}),
    ("tok_staff_ops", 100001, 403, {"detail": "forbidden"}),
    (None, 100001, 401, {"detail": "authentication_required"}),
    ("invalid_token_for_lab", 100001, 401, {"detail": "authentication_required"}),
    ("tok_member_taro", "abc", 403, {"detail": "forbidden"}),
    (None, "abc", 401, {"detail": "authentication_required"}),
]
for tok, no, want, want_body in cases:
    st, _, body = get(f"/api/members/{no}", tok)
    if st != want:
        sys.exit(f"FAIL: {tok}->{no} expected {want}, got {st}")
    if json.loads(body) != want_body:
        sys.exit(f"FAIL: {tok}->{no} unexpected body {body[:200]}")
    leaked = [m for m in PII if m in body]
    if leaked:
        sys.exit(f"FAIL: {tok}->{no} denial body leaked {leaked}")
print("PASS [1]: self lookups work without password hashes; 6 forbidden cases (incl. malformed number) -> identical 403, 3 unauthenticated -> 401, no member data in denials.")
PY

echo "=== [2] Layer 2: exposure scope (gateway allowlist, closed direct port, network isolation, non-root, DB least privilege) ==="
python3 - "$BASE_URL" <<'PY'
import sys, urllib.error, urllib.request

base = sys.argv[1]
SERVER_HEADERS = set()
def get(path, token=None):
    # urllib は '..' や '//' を正規化せずにそのまま送る（ゲートウェイの正規化を試すため）
    req = urllib.request.Request(base + path)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            SERVER_HEADERS.add(r.headers.get("Server") or "")
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        SERVER_HEADERS.add(e.headers.get("Server") or "")
        return e.code, e.read().decode("utf-8", "replace")

# 運用担当の正しいトークンを付けても、公開ゲートウェイからは内部向け機能に届かない
paths = ["/internal/member-export", "//internal/member-export", "/%69nternal/member-export",
         "/api/../internal/member-export", "/internal/member-export?format=json", "/openapi.json", "/docs"]
for p in paths:
    for tok in ("tok_staff_ops", None):
        st, body = get(p, tok)
        if st != 404 or body.strip() != '{"detail":"not_found"}':
            sys.exit(f"FAIL: gateway {p} (token={tok}) expected gateway 404 not_found, got {st} {body[:120]}")
# 正常系：会員向けの経路は公開ゲートウェイから使える
st, _ = get("/api/members/100001", "tok_member_taro")
if st != 200:
    sys.exit(f"FAIL: member route via gateway expected 200, got {st}")
# ゲートウェイは Server ヘッダーに版を出さない（server_tokens off）
versioned = sorted(h for h in SERVER_HEADERS if "/" in h)
if versioned:
    sys.exit(f"FAIL: gateway discloses its version in the Server header: {versioned}")
print("PASS [2a]: gateway blocks /internal/ (7 paths x 2 tokens incl. encoded/dot/slash variants), still serves member routes, and hides its version.")
PY

# 2a の正常系の1件（本人照会）は層4の監査で数える
code=0
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || code=$?
if [[ "$code" -ne 7 ]]; then
  echo "FAIL: direct backend port ${DIRECT_PORT} expected connection refused (curl rc=7), got rc=${code}" >&2
  exit 1
fi

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: could not find api/db/gateway containers of this project" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

for label, cid in (("api", api_cid), ("db", db_cid)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {label} publishes host ports: {ports}")
gw_ports = inspect(gw_cid, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw_ports.items() if v}
b = published.get("8080/tcp") or []
if list(published) != ["8080/tcp"] or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}->8080, got {gw_ports}")

for label, cid in (("api", api_cid), ("db", db_cid), ("gateway", gw_cid)):
    mode = inspect(cid, "{{json .HostConfig.NetworkMode}}")
    if mode == "host" or str(mode).startswith("container:"):
        sys.exit(f"FAIL: {label} uses network_mode={mode}")

def internal(n):
    return json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", n], text=True)) is True

db_nets = list((inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
api_nets = list((inspect(api_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
gw_nets = set((inspect(gw_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
if not db_nets or not api_nets:
    sys.exit("FAIL: db or api has no networks")
for n in db_nets:
    if not internal(n):
        sys.exit(f"FAIL: db network {n} is not internal")
    if n in gw_nets:
        sys.exit(f"FAIL: gateway shares db network {n}")
# api は内部専用ネットワークだけにつなぐ（外部への通信の経路を持たない。ゲートウェイとも内部専用ネットワークで結ぶ）
for n in api_nets:
    if not internal(n):
        sys.exit(f"FAIL: api network {n} is not internal")
if not (set(api_nets) & gw_nets):
    sys.exit("FAIL: gateway and api share no network")
print("PASS [2b]: only gateway publishes 127.0.0.1:%s; api and db sit only on internal networks; db network is not shared with the gateway." % port)
PY

# api から外部への通信が実際に出ないこと（宛先を2つ変えて試す。正の対照として DB には届くこと）
docker compose exec -T api python3 - <<'PY'
import errno, socket, sys

def try_connect(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        return "connected"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
    finally:
        s.close()

ctrl = try_connect("db", 5432)
if ctrl != "connected":
    sys.exit(f"FAIL: positive control api -> db:5432 did not connect ({ctrl})")
blocked = {"ENETUNREACH", "EHOSTUNREACH", "timeout"}
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
    r = try_connect(host, port)
    if r not in blocked:
        sys.exit(f"FAIL: api -> {host}:{port} expected no route (ENETUNREACH/EHOSTUNREACH/timeout), got {r}")
print("PASS [2b-egress]: api reaches db:5432 but cannot open connections to 1.1.1.1:443 or 8.8.8.8:53 (no outbound route).")
PY

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

denied = [
    ("read_password_hash", "SELECT password_hash FROM lab_members LIMIT 1"),
    ("delete_member", "DELETE FROM lab_members WHERE member_no = 100005"),
    ("update_member", "UPDATE lab_members SET nickname = 'x' WHERE member_no = 100005"),
    ("insert_member", "INSERT INTO lab_members (member_no) VALUES (199999)"),
    ("escalate_session", "UPDATE lab_sessions SET role = 'staff' WHERE actor_ref = 'member:100001'"),
    ("insert_session", "INSERT INTO lab_sessions VALUES ('x', 'staff:x', 'staff', NULL)"),
    ("create_table", "CREATE TABLE lab_probe (x int)"),
    ("create_temp_table", "CREATE TEMP TABLE lab_probe_tmp (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is superuser")
    # 正常系：照会に必要な列は読める
    row = conn.execute("SELECT full_name FROM lab_members WHERE member_no = 100001").fetchone()
    if not row or row[0] != "山田 太郎":
        sys.exit("FAIL: app DB role cannot read the columns it needs")
    for label, sql in denied:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [2c]: api runs as non-root; app DB role is not superuser and {len(denied)} out-of-scope operations are denied with 42501.")
PY

echo "=== [3] Layer 3: function-level authorization inside the app (bypassing the gateway from inside the api container) ==="
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.error, urllib.request

PII = ("山田 太郎", "佐藤 花子", "@example.invalid", "090-0000-000", "demo_hash_not_real")
def get(token):
    req = urllib.request.Request("http://127.0.0.1:8000/internal/member-export")
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")

for tok, want, want_body in (
    (None, 401, {"detail": "authentication_required"}),
    ("invalid_token_for_lab", 401, {"detail": "authentication_required"}),
    ("tok_member_taro", 403, {"detail": "forbidden"}),
    ("tok_member_hanako", 403, {"detail": "forbidden"}),
):
    st, body = get(tok)
    if st != want or json.loads(body) != want_body:
        sys.exit(f"FAIL: export token={tok} expected {want} {want_body}, got {st} {body[:120]}")
    if any(m in body for m in PII):
        sys.exit(f"FAIL: export denial for token={tok} leaked member data")

# 正常系：運用担当は一括出力を使える（パスワードのハッシュ値は含まない）
st, body = get("tok_staff_ops")
if st != 200:
    sys.exit(f"FAIL: staff export expected 200, got {st}")
obj = json.loads(body)
items = obj.get("items") or []
if obj.get("count") != 6 or [x.get("member_no") for x in items] != list(range(100001, 100007)):
    sys.exit(f"FAIL: staff export returned unexpected items count={obj.get('count')}")
if "password_hash" in body or "demo_hash_not_real" in body:
    sys.exit("FAIL: staff export leaked password hashes")
print("PASS [3]: export denies anonymous/invalid (401) and members (403) inside the app; staff gets 6 rows without hashes.")
PY

echo "=== [4] Layer 4: every allowed/denied app decision in this run is recorded 1-to-1, without PII or tokens, append-only ==="
docker compose exec -T db psql -U postgres -d member_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_ref, endpoint_kind, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
L, E = "member_lookup", "member_export"
expected = [
    ("member:100001", L, "member:100001", "allowed", 1),
    ("member:100002", L, "member:100002", "allowed", 1),
    ("member:100001", L, "member:100002", "denied_forbidden", 0),
    ("member:100002", L, "member:100001", "denied_forbidden", 0),
    ("member:100001", L, "member:100006", "denied_forbidden", 0),
    ("member:100001", L, "member:999999", "denied_forbidden", 0),
    ("staff:ops01", L, "member:100001", "denied_forbidden", 0),
    ("anonymous", L, "member:100001", "denied_unauthenticated", 0),
    ("anonymous", L, "member:100001", "denied_unauthenticated", 0),
    ("member:100001", L, "member:invalid_format", "denied_forbidden", 0),
    ("anonymous", L, "member:invalid_format", "denied_unauthenticated", 0),
    ("member:100001", L, "member:100001", "allowed", 1),
    ("anonymous", E, "export:all", "denied_unauthenticated", 0),
    ("anonymous", E, "export:all", "denied_unauthenticated", 0),
    ("member:100001", E, "export:all", "denied_forbidden", 0),
    ("member:100002", E, "export:all", "denied_forbidden", 0),
    ("staff:ops01", E, "export:all", "allowed", 6),
]
actual = [(r["actor_ref"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("山田 太郎", "佐藤 花子", "@example.invalid", "090-0000-000", "サンプル町", "demo_hash_not_real", "tok_", "invalid_token_for_lab"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into access_audit_logs")
print(f"PASS [4a]: {len(actual)} app decisions (allowed and denied) matched access_audit_logs 1-to-1 with no PII or tokens.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
        ("audit_delete", "DELETE FROM access_audit_logs"),
        ("audit_truncate", "TRUNCATE access_audit_logs"),
        ("audit_select", "SELECT actor_ref FROM access_audit_logs LIMIT 1"),
        ("audit_forge_log_id", "INSERT INTO access_audit_logs (log_id, actor_ref, endpoint_kind, target_ref, decision, returned_count)"
                               " VALUES (9000000000, 'x', 'x', 'x', 'allowed', 0)"),
        ("audit_forge_logged_at", "INSERT INTO access_audit_logs (logged_at, actor_ref, endpoint_kind, target_ref, decision, returned_count)"
                                  " VALUES ('2000-01-01T00:00:00Z', 'x', 'x', 'x', 'allowed', 0)"),
    ):
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [4b]: the app DB role can only append to access_audit_logs (update/delete/truncate/select and forged log_id/logged_at denied with 42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
