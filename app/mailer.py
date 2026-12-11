"""教材用のメール配信システム（模擬）。実際のメールは送らず mail_outbox に1宛先1行で積む。

solution ブランチ（多層修正済み）：
- 層2（メール配信システム）：資格情報ごとの権限範囲（scopes）を確かめ、宛先・件名の改行を拒否する
- 層3（認証情報）：無効化された資格情報（revoked_at）を拒否する
- 層4（検知）：すべての呼び出しを、資格情報の値・宛先・本文を含めずに mail_access_logs へ記録する
"""
import os
import re
from typing import Any

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE_ID = "jusnity-lab-d132-mailer"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
FROM_ADDR = "no-reply@shop.example.invalid"
KEY_HEADER = "x-lab-mail-key"
MAX_TRANSACTIONAL_RCPTS = 5
ADDR_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}")

app = FastAPI(title="Lab Mail Delivery (demo)", docs_url=None, redoc_url=None, openapi_url=None)

CUSTOMER_SQL = """
SELECT c.customer_id, c.email, c.full_name, c.address, c.phone, c.region,
       o.order_no, o.item_summary, o.amount_jpy
FROM customers c
LEFT JOIN LATERAL (
    SELECT order_no, item_summary, amount_jpy FROM orders
    WHERE orders.customer_id = c.customer_id ORDER BY ordered_at DESC LIMIT 1
) o ON TRUE
"""


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def as_list(value: Any) -> list[str] | None:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    return None


def valid_addr(a: str) -> bool:
    return ADDR_RE.fullmatch(a) is not None


def customer_dict(row) -> dict:
    keys = ("customer_id", "email", "full_name", "address", "phone", "region", "order_no", "item_summary", "amount_jpy")
    return dict(zip(keys, row))


def render_order_summary(c: dict) -> str:
    return (
        f"{c['full_name']} 様\n"
        f"ご注文番号: {c['order_no']}\n"
        f"内容: {c['item_summary']}（{c['amount_jpy']} 円）\n"
        f"お届け先: {c['address']}\n"
        f"電話番号: {c['phone']}\n"
        f"メールアドレス: {c['email']}\n"
    )


def deliver(conn, to: list[str], cc: list[str], bcc: list[str], subject: str, body: str) -> int:
    """宛先は検査済みのものだけを受け取り、ヘッダー文字列を経由せずに送信箱へ積む（模擬 MTA）。"""
    rcpts = [*to, *cc, *bcc]
    for rcpt in rcpts:
        conn.execute(
            "INSERT INTO mail_outbox (rcpt, subject, body) VALUES (%s, %s, %s)",
            (rcpt, subject, body),
        )
    return len(rcpts)


def audit(conn, cred_label: str | None, endpoint: str, decision: str, recipient_count: int = 0) -> None:
    # 層4：資格情報の値・宛先・本文は書かない（ラベル・操作・判定・宛先数だけ）
    conn.execute(
        "INSERT INTO mail_access_logs (cred_label, endpoint, decision, recipient_count) VALUES (%s, %s, %s, %s)",
        (cred_label, endpoint, decision, recipient_count),
    )


def authenticate(conn, request: Request) -> tuple[str | None, set[str], str]:
    """(label, scopes, status) を返す。status は ok / unknown / revoked。"""
    key = request.headers.get(KEY_HEADER, "")
    if not key:
        return None, set(), "unknown"
    row = conn.execute(
        "SELECT label, scopes, revoked_at FROM mail_api_credentials "
        "WHERE key_sha256 = encode(sha256(convert_to(%s, 'UTF8')), 'hex')",
        (key,),
    ).fetchone()
    if row is None:
        return None, set(), "unknown"
    label, scopes, revoked_at = row
    if revoked_at is not None:  # 層3：無効化済みの資格情報は使えない
        return label, set(), "revoked"
    return label, set(scopes or []), "ok"


def has_scope(scopes: set[str], needed: str) -> bool:
    return needed in scopes  # 層2：資格情報ごとの権限範囲


def deny(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers={"Cache-Control": "no-store"})


def auth_or_deny(conn, request: Request, endpoint: str):
    label, scopes, status = authenticate(conn, request)
    if status == "unknown":
        audit(conn, None, endpoint, "denied_unauthenticated")
        return None, None, deny(401, "invalid_credential")
    if status == "revoked":
        audit(conn, label, endpoint, "denied_revoked")
        return None, None, deny(401, "invalid_credential")
    return label, scopes, None


@app.get("/mail/v1/health")
def health():
    return {"service": SERVICE_ID, "variant": VARIANT}


@app.get("/mail/v1/recipients")
def recipients(request: Request):
    with db() as conn:
        label, scopes, denied = auth_or_deny(conn, request, "recipients")
        if denied is not None:
            return denied
        if not has_scope(scopes, "recipients:read"):
            audit(conn, label, "recipients", "denied_scope")
            return deny(403, "scope_insufficient")
        rows = [customer_dict(r) for r in conn.execute(CUSTOMER_SQL + " ORDER BY c.customer_id").fetchall()]
        audit(conn, label, "recipients", "allowed", len(rows))
    return JSONResponse({"count": len(rows), "recipients": rows}, headers={"Cache-Control": "no-store"})


@app.post("/mail/v1/send")
async def send(request: Request):
    try:
        payload = await request.json()
    except Exception:
        payload = None
    with db() as conn:
        label, scopes, denied = auth_or_deny(conn, request, "send")
        if denied is not None:
            return denied
        if not isinstance(payload, dict):
            audit(conn, label, "send", "denied_invalid")
            return deny(422, "invalid_request")
        to, cc, bcc = as_list(payload.get("to")), as_list(payload.get("cc")), as_list(payload.get("bcc"))
        subject = payload.get("subject", "お知らせ")
        body = payload.get("body", "")
        if (
            to is None or cc is None or bcc is None
            or not isinstance(subject, str) or not isinstance(body, str)
            or any(ch in subject for ch in "\r\n") or len(subject) > 200 or len(body) > 10000
            or not all(valid_addr(a) for a in [*to, *cc, *bcc])
        ):
            audit(conn, label, "send", "denied_invalid")
            return deny(422, "invalid_request")

        segment = payload.get("segment")
        template = payload.get("template")
        raw_cid = payload.get("customer_id")
        bulk = any(v is not None for v in (segment, template, raw_cid)) or bool(cc) or bool(bcc)
        if bulk:
            # 一斉送信・顧客情報の差し込み・cc/bcc は campaign:send を持つ資格情報だけ
            if not has_scope(scopes, "campaign:send"):
                audit(conn, label, "send", "denied_scope")
                return deny(403, "scope_insufficient")
            if (segment is not None and segment != "all_customers") or (template is not None and template != "order_summary"):
                audit(conn, label, "send", "denied_invalid")
                return deny(422, "invalid_request")
            total = 0
            if segment == "all_customers":
                for row in conn.execute(CUSTOMER_SQL + " ORDER BY c.customer_id").fetchall():
                    c = customer_dict(row)
                    text = render_order_summary(c) if template == "order_summary" else body
                    total += deliver(conn, [c["email"]], cc, bcc, subject, text)
            else:
                if template == "order_summary" and raw_cid is not None:
                    if isinstance(raw_cid, bool):
                        audit(conn, label, "send", "denied_invalid")
                        return deny(422, "invalid_request")
                    try:
                        cid = int(raw_cid)
                    except (TypeError, ValueError):
                        audit(conn, label, "send", "denied_invalid")
                        return deny(422, "invalid_request")
                    row = conn.execute(CUSTOMER_SQL + " WHERE c.customer_id = %s", (cid,)).fetchone()
                    if row is None:
                        audit(conn, label, "send", "denied_invalid")
                        return deny(404, "customer_not_found")
                    body = render_order_summary(customer_dict(row))
                if not to:
                    audit(conn, label, "send", "denied_invalid")
                    return deny(422, "invalid_request")
                total = deliver(conn, to, cc, bcc, subject, body)
            audit(conn, label, "send", "allowed", total)
            return {"status": "queued", "recipients": total}

        if not has_scope(scopes, "send:transactional"):
            audit(conn, label, "send", "denied_scope")
            return deny(403, "scope_insufficient")
        if not to or len(to) > MAX_TRANSACTIONAL_RCPTS:
            audit(conn, label, "send", "denied_invalid")
            return deny(422, "invalid_request")
        total = deliver(conn, to, [], [], subject, body)
        audit(conn, label, "send", "allowed", total)
    return {"status": "queued", "recipients": total}
