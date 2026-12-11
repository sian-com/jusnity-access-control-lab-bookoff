import os
import re
from typing import Optional

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-member-portal-lab"

app = FastAPI(title="Demo Member Portal", docs_url=None, redoc_url=None, openapi_url=None)

# 本人に返す項目（パスワードのハッシュ値は返さない。DB 側でもこの列だけを SELECT 可能にしている）
MEMBER_SELF_COLUMNS = (
    "member_no", "full_name", "nickname", "birth_date", "gender", "occupation",
    "email", "phone", "postal_code", "address", "point_card_no", "member_status",
)
# 運用担当の一括出力で返す項目（連絡に必要な範囲だけ）
EXPORT_COLUMNS = ("member_no", "full_name", "email", "phone", "member_status")

NO_STORE = {"Cache-Control": "no-store"}

# 会員番号の形式（半角数字1〜9桁）。形式が違う要求も 422 で素通りさせず、認証・認可の判断と記録を通す
MEMBER_NO_RE = re.compile(r"[0-9]{1,9}")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def jsonable(row: dict) -> dict:
    return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}


def reply(status: int, body: dict) -> JSONResponse:
    return JSONResponse(status_code=status, content=body, headers=NO_STORE)


def resolve_session(authorization: Optional[str]) -> Optional[dict]:
    """Bearer トークンから利用者を特定する。無い・無効なら None（呼び出し側で 401 にして記録する）。"""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT actor_ref, role, member_no FROM lab_sessions WHERE api_token = %s", (token,))
        return cur.fetchone()


def audit(actor_ref: str, endpoint_kind: str, target_ref: str, decision: str, returned_count: int) -> None:
    """許可・拒否の両方を追記する。氏名・連絡先・ハッシュ値・トークンは書かない（識別子と判定だけ）。"""
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO access_audit_logs (actor_ref, endpoint_kind, target_ref, decision, returned_count)"
            " VALUES (%s, %s, %s, %s, %s)",
            (actor_ref, endpoint_kind, target_ref, decision, returned_count),
        )


def deny_unauthenticated(kind: str, target: str) -> JSONResponse:
    audit("anonymous", kind, target, "denied_unauthenticated", 0)
    return reply(401, {"detail": "authentication_required"})


def deny_forbidden(actor_ref: str, kind: str, target: str) -> JSONResponse:
    audit(actor_ref, kind, target, "denied_forbidden", 0)
    # 他人の番号と存在しない番号を同じ応答にし、番号の有無を推測させない
    return reply(403, {"detail": "forbidden"})


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(member_no) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "members_seeded": cnt}


@app.get("/api/members/{member_no}")
def get_member(member_no: str, authorization: Optional[str] = Header(default=None)):
    # 番号は文字列で受ける（形式の誤りも 401/403 で返し、記録に残す）。記録には入力そのものを書かない
    number = int(member_no) if MEMBER_NO_RE.fullmatch(member_no) else None
    kind, target = "member_lookup", (f"member:{number}" if number is not None else "member:invalid_format")
    session = resolve_session(authorization)
    if session is None:
        return deny_unauthenticated(kind, target)
    # オブジェクト単位の認可：会員本人の番号だけを許可する（運用担当などの他の役割・形式の誤りも既定で拒否）
    if number is None or session["role"] != "member" or session["member_no"] != number:
        return deny_forbidden(session["actor_ref"], kind, target)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            f"SELECT {', '.join(MEMBER_SELF_COLUMNS)} FROM lab_members WHERE member_no = %s",
            (number,),
        )
        row = cur.fetchone()
    if not row:
        return deny_forbidden(session["actor_ref"], kind, target)
    audit(session["actor_ref"], kind, target, "allowed", 1)
    return reply(200, jsonable(row))


@app.get("/internal/member-export")
def export_members(authorization: Optional[str] = Header(default=None)):
    kind, target = "member_export", "export:all"
    session = resolve_session(authorization)
    if session is None:
        return deny_unauthenticated(kind, target)
    # 機能単位の認可：既定で拒否し、運用担当（staff）にだけ明示的に許可する
    if session["role"] != "staff":
        return deny_forbidden(session["actor_ref"], kind, target)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {', '.join(EXPORT_COLUMNS)} FROM lab_members ORDER BY member_no")
        rows = [jsonable(r) for r in cur.fetchall()]
    audit(session["actor_ref"], kind, target, "allowed", len(rows))
    return reply(200, {"count": len(rows), "items": rows})
