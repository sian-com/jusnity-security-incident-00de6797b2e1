"""教材用のメール配信システム（模擬）。実際のメールは送らず mail_outbox に1宛先1行で積む。

main ブランチ（脆弱性あり）の構成：
- 資格情報は DB の SHA-256 と照合するが、無効化（revoked_at）も権限範囲（scopes）も見ない
- 顧客一覧の取得（/mail/v1/recipients）と、全顧客あての一斉送信・顧客情報の差し込みを、どの資格情報でも使える
- 宛先・件名を検査せずにヘッダー文字列へ連結する（改行を入れると宛先ヘッダーを足せる）
- アクセス記録（mail_access_logs）を書かない
"""
import os
from typing import Any

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE_ID = "jusnity-lab-d132-mailer"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
FROM_ADDR = "no-reply@shop.example.invalid"
KEY_HEADER = "x-lab-mail-key"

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


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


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
    """ヘッダー文字列を組み立て、To/Cc/Bcc 行から宛先を読み取って送信箱に積む（模擬 MTA）。"""
    head = f"From: {FROM_ADDR}\nTo: {', '.join(to)}\n"
    if cc:
        head += f"Cc: {', '.join(cc)}\n"
    if bcc:
        head += f"Bcc: {', '.join(bcc)}\n"
    head += f"Subject: {subject}\n"
    rcpts: list[str] = []
    for line in head.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() in ("to", "cc", "bcc"):
            rcpts.extend(a.strip() for a in value.split(",") if a.strip())
    for rcpt in rcpts:
        conn.execute(
            "INSERT INTO mail_outbox (rcpt, subject, body) VALUES (%s, %s, %s)",
            (rcpt, subject.splitlines()[0] if subject else "", body),
        )
    return len(rcpts)


def authenticate(conn, request: Request):
    key = request.headers.get(KEY_HEADER, "")
    if not key:
        return None
    row = conn.execute(
        "SELECT label FROM mail_api_credentials "
        "WHERE key_sha256 = encode(sha256(convert_to(%s, 'UTF8')), 'hex')",
        (key,),
    ).fetchone()
    # 不備：revoked_at（無効化）と scopes（権限範囲）を確かめない
    return row[0] if row else None


def deny(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers={"Cache-Control": "no-store"})


@app.get("/mail/v1/health")
def health():
    return {"service": SERVICE_ID, "variant": VARIANT}


@app.get("/mail/v1/recipients")
def recipients(request: Request):
    with db() as conn:
        if authenticate(conn, request) is None:
            return deny(401, "invalid_credential")
        rows = [customer_dict(r) for r in conn.execute(CUSTOMER_SQL + " ORDER BY c.customer_id").fetchall()]
    # 不備：配信用の資格情報で、顧客の氏名・住所・電話番号・注文内容まで一覧で返す
    return {"count": len(rows), "recipients": rows}


@app.post("/mail/v1/send")
async def send(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return deny(422, "invalid_request")
    if not isinstance(payload, dict):
        return deny(422, "invalid_request")
    with db() as conn:
        if authenticate(conn, request) is None:
            return deny(401, "invalid_credential")
        to, cc, bcc = as_list(payload.get("to")), as_list(payload.get("cc")), as_list(payload.get("bcc"))
        subject = str(payload.get("subject") or "お知らせ")
        body = str(payload.get("body") or "")
        template = payload.get("template")
        segment = payload.get("segment")
        total = 0
        if segment == "all_customers":
            # 不備：どの資格情報でも全顧客あての一斉送信と顧客情報の差し込みができる
            for row in conn.execute(CUSTOMER_SQL + " ORDER BY c.customer_id").fetchall():
                c = customer_dict(row)
                text = render_order_summary(c) if template == "order_summary" else body
                total += deliver(conn, [c["email"]], cc, bcc, subject, text)
        else:
            if template == "order_summary" and payload.get("customer_id") is not None:
                row = conn.execute(CUSTOMER_SQL + " WHERE c.customer_id = %s", (int(payload["customer_id"]),)).fetchone()
                if row is None:
                    return deny(404, "customer_not_found")
                body = render_order_summary(customer_dict(row))
            if not to:
                return deny(422, "invalid_request")
            total = deliver(conn, to, cc, bcc, subject, body)
    return {"status": "queued", "recipients": total}
