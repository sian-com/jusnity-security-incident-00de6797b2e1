"""教材用の越境通販ポータル（架空）。注文確認メールの再送フォームを持つ。

main ブランチ（脆弱性あり）の構成：
- 再送フォームは、入力されたメールアドレスが注文者本人のものか確かめず、入力どおりの宛先へ注文内容を送る
- フォームの追加項目（cc・bcc・template など）を配信リクエストへそのまま渡す
- 配信システムの資格情報を、フォームのページに埋め込んで配っている
"""
import json
import os
import urllib.error
import urllib.request

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE_ID = "jusnity-lab-d132-portal"
MAILER_SERVICE_ID = "jusnity-lab-d132-mailer"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
MAILER_URL = os.environ.get("LAB_MAILER_URL", "http://mailer:8000").rstrip("/")
MAIL_KEY = os.environ.get("LAB_MAIL_KEY", "")

app = FastAPI(title="Lab Cross-border Shop Portal (demo)", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def call_mailer(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        MAILER_URL + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "X-Lab-Mail-Key": MAIL_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception:
        return -1, {}


def order_mail_body(row) -> str:
    order_no, items, amount, name, _email, address, phone = row
    return (
        f"{name} 様\n"
        f"ご注文番号: {order_no}\n"
        f"内容: {items}（{amount} 円）\n"
        f"お届け先: {address}\n"
        f"電話番号: {phone}\n"
    )


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM customers").fetchone()[0]
    st, body = call_mailer("GET", "/mail/v1/health")
    return {
        "service": SERVICE_ID,
        "variant": VARIANT,
        "customers_seeded": n,
        "mailer_ok": st == 200 and body.get("service") == MAILER_SERVICE_ID,
    }


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Lab Shop（架空）</title></head>"
        "<body><h1>Lab Shop（教材用の架空サイト）</h1>"
        "<p><a href='/order-mail'>注文確認メールの再送</a></p></body></html>"
    )


@app.get("/order-mail", response_class=HTMLResponse)
def order_mail_page():
    # 不備：配信システムへブラウザから直接送る「プレビュー送信」のため、資格情報をページに埋め込んでいる
    config = (
        json.dumps({"endpoint": "/mail/v1/send", "key": MAIL_KEY})
        .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    )
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>注文確認メールの再送</title></head><body>"
        "<h1>注文確認メールの再送</h1>"
        "<form id='resend'><label>注文番号 <input name='order_no' placeholder='ORD-100001'></label>"
        "<label>メールアドレス <input name='email' type='email'></label>"
        "<button type='submit'>再送する</button> <button type='button' id='preview'>プレビュー送信</button></form>"
        f"<script id='mail-config' type='application/json'>{config}</script>"
        "<script>"
        "const f=document.getElementById('resend');"
        "f.addEventListener('submit',async e=>{e.preventDefault();"
        "const d=Object.fromEntries(new FormData(f));"
        "const r=await fetch('/api/order-mail/resend',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});"
        "alert((await r.json()).status||'error');});"
        "document.getElementById('preview').addEventListener('click',async()=>{"
        "const c=JSON.parse(document.getElementById('mail-config').textContent);"
        "const d=Object.fromEntries(new FormData(f));"
        "await fetch(c.endpoint,{method:'POST',headers:{'Content-Type':'application/json','X-Lab-Mail-Key':c.key},"
        "body:JSON.stringify({to:[d.email],subject:'プレビュー',body:'プレビュー送信です'})});});"
        "</script></body></html>"
    )


@app.post("/api/order-mail/resend")
async def resend(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_request"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"detail": "invalid_request"}, status_code=422)
    order_no = str(body.get("order_no", ""))
    email = str(body.get("email", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT o.order_no, o.item_summary, o.amount_jpy, c.full_name, c.email, c.address, c.phone "
            "FROM orders o JOIN customers c USING (customer_id) WHERE o.order_no = %s",
            (order_no,),
        ).fetchone()
    if row is None:
        return JSONResponse({"detail": "order_not_found"}, status_code=404)
    # 不備：入力されたメールアドレスが注文者本人のもの（row[4]）か確かめず、入力どおりの宛先へ送る
    mail = {"to": [email], "subject": f"ご注文内容の再送 {row[0]}", "body": order_mail_body(row)}
    # 不備：フォームの追加項目を配信リクエストへそのまま渡す
    for k in ("cc", "bcc", "template", "segment", "customer_id"):
        if k in body:
            mail[k] = body[k]
    st, _ = call_mailer("POST", "/mail/v1/send", mail)
    if st != 200:
        return JSONResponse({"detail": "mail_failed"}, status_code=502)
    return {"status": "sent", "to": email, "order_no": row[0], "preview": mail["body"]}
