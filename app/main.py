import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-member-portal-lab"

app = FastAPI(title="Demo Member Portal", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate(authorization: Optional[str]) -> dict:
    """Bearer トークンから利用者（会員または運用担当）を特定する。認証だけを行う。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT actor_ref, role, member_no FROM lab_sessions WHERE api_token = %s", (token,))
        session = cur.fetchone()
    if not session:
        raise HTTPException(status_code=401, detail="invalid_token")
    return session


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "members_seeded": cnt}


@app.get("/api/members/{member_no}")
def get_member(member_no: int, authorization: Optional[str] = Header(default=None)):
    # 会員情報の照会機能。
    # ログインしているか（認証）は確かめるが、要求した会員番号が本人のものかどうか（認可）を確かめていない。
    # 会員番号を1つずつ変えれば、ほかの会員の登録情報を取得できる。応答にはパスワードのハッシュ値まで含まれる。
    authenticate(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM lab_members WHERE member_no = %s", (member_no,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="member_not_found")
    return row


@app.get("/internal/member-export")
def export_members():
    # 運用担当向けの会員情報一括出力機能（社内の作業用として作られた想定）。
    # 「内部向け」という名前だけで守られており、利用者の確認も役割（運用担当かどうか）の確認もしていない。
    # ゲートウェイがすべての経路を転送しているため、外部からも呼び出せる。
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM lab_members ORDER BY member_no")
        rows = cur.fetchall()
    return {"count": len(rows), "items": rows}
