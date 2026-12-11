"""教材用の越境通販ポータル（架空）。注文確認メールの再送フォームを持つ。

solution ブランチ（多層修正済み）：
- 層1（入力フォーム）：入力されたアドレスが注文者の登録アドレスと一致するときだけ、登録アドレスあてに送る。
  一致しない・注文がないときも同じ応答を返す。追加項目・改行・形式違いの値は受け付けない
- 層3（認証情報）：配信システムの資格情報をページに埋め込まない（portal の環境変数だけに置く）
"""
import json
import os
import re
import urllib.error
import urllib.request

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError

SERVICE_ID = "jusnity-lab-d132-portal"
MAILER_SERVICE_ID = "jusnity-lab-d132-mailer"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
MAILER_URL = os.environ.get("LAB_MAILER_URL", "http://mailer:8000").rstrip("/")
MAIL_KEY = os.environ.get("LAB_MAIL_KEY", "")

ORDER_RE = re.compile(r"ORD-[0-9]{6}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}")
ACCEPTED = {"status": "accepted", "message": "登録済みのメールアドレスと一致するご注文があれば、登録アドレスへ再送します。"}

app = FastAPI(title="Lab Cross-border Shop Portal (demo)", docs_url=None, redoc_url=None, openapi_url=None)


class ResendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    order_no: str
    email: str


def invalid() -> JSONResponse:
    return JSONResponse({"detail": "invalid_request"}, status_code=422, headers={"Cache-Control": "no-store"})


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
    # 層3：配信システムの資格情報はページに出さない。ブラウザは portal の API だけを呼ぶ
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>注文確認メールの再送</title></head><body>"
        "<h1>注文確認メールの再送</h1>"
        "<form id='resend'><label>注文番号 <input name='order_no' placeholder='ORD-100001'></label>"
        "<label>メールアドレス <input name='email' type='email'></label>"
        "<button type='submit'>再送する</button></form>"
        "<script>"
        "const f=document.getElementById('resend');"
        "f.addEventListener('submit',async e=>{e.preventDefault();"
        "const d=Object.fromEntries(new FormData(f));"
        "const r=await fetch('/api/order-mail/resend',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});"
        "alert((await r.json()).status||'error');});"
        "</script></body></html>"
    )


@app.post("/api/order-mail/resend")
async def resend(request: Request):
    try:
        raw = await request.json()
        req = ResendRequest.model_validate(raw)
    except (ValueError, ValidationError):
        return invalid()
    # 層1：形式を固定し、改行や区切り文字を含む値を受け付けない
    if ORDER_RE.fullmatch(req.order_no) is None or EMAIL_RE.fullmatch(req.email) is None:
        return invalid()
    with db() as conn:
        row = conn.execute(
            "SELECT o.order_no, o.item_summary, o.amount_jpy, c.full_name, c.email, c.address, c.phone "
            "FROM orders o JOIN customers c USING (customer_id) WHERE o.order_no = %s",
            (req.order_no,),
        ).fetchone()
    # 層1：注文者本人の登録アドレスと一致するときだけ、入力値ではなく登録アドレスへ送る
    if row is not None and row[4].casefold() == req.email.casefold():
        mail = {"to": [row[4]], "subject": f"ご注文内容の再送 {row[0]}", "body": order_mail_body(row)}
        st, _ = call_mailer("POST", "/mail/v1/send", mail)
        if st != 200:
            print(f"resend: mailer returned {st}", flush=True)
    # 一致しない・注文がない・送信に失敗した場合も同じ応答にして、注文番号とアドレスの組を探らせない
    return JSONResponse(ACCEPTED, status_code=202, headers={"Cache-Control": "no-store"})
