-- 教材用の架空データベース（実在の組織・人物・システムとは無関係）
-- 越境通販の注文情報と、メール配信システムの資格情報・送信記録を持つ最小構成

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';
CREATE ROLE mailer_app LOGIN PASSWORD 'mailer_app_demo_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app, mailer_app;

CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    email       TEXT NOT NULL UNIQUE,
    full_name   TEXT NOT NULL,
    address     TEXT NOT NULL,
    phone       TEXT NOT NULL,
    region      TEXT NOT NULL
);

CREATE TABLE orders (
    order_id     SERIAL PRIMARY KEY,
    order_no     TEXT NOT NULL UNIQUE,
    customer_id  INTEGER NOT NULL REFERENCES customers(customer_id),
    item_summary TEXT NOT NULL,
    amount_jpy   INTEGER NOT NULL,
    ordered_at   TIMESTAMPTZ NOT NULL
);

-- メール配信システムの API 資格情報（平文は持たず SHA-256 だけを保存する）
CREATE TABLE mail_api_credentials (
    cred_id    SERIAL PRIMARY KEY,
    label      TEXT NOT NULL UNIQUE,
    key_sha256 TEXT NOT NULL UNIQUE,
    scopes     TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

-- 送信の模擬（実際の SMTP 送信はしない。宛先1件ごとに1行）
CREATE TABLE mail_outbox (
    msg_id    BIGSERIAL PRIMARY KEY,
    rcpt      TEXT NOT NULL,
    subject   TEXT NOT NULL,
    body      TEXT NOT NULL,
    queued_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 配信 API へのアクセス記録（資格情報の値・宛先・本文は書かない）
CREATE TABLE mail_access_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    cred_label      TEXT,
    endpoint        TEXT NOT NULL,
    decision        TEXT NOT NULL,
    recipient_count INTEGER NOT NULL DEFAULT 0
);

INSERT INTO customers (customer_id, email, full_name, address, phone, region) VALUES
    (1, 'taro.yamada@example.invalid',     '山田 太郎', '東京都サンプル区架空町1-1-1', '090-0000-0011', 'TW'),
    (2, 'hanako.sato@example.invalid',     '佐藤 花子', '東京都サンプル区架空町2-2-2', '090-0000-0012', 'HK'),
    (3, 'ichiro.suzuki@example.invalid',   '鈴木 一郎', '東京都サンプル区架空町3-3-3', '090-0000-0013', 'US'),
    (4, 'misaki.takahashi@example.invalid','高橋 美咲', '東京都サンプル区架空町4-4-4', '090-0000-0014', 'KR'),
    (5, 'kenta.tanaka@example.invalid',    '田中 健太', '東京都サンプル区架空町5-5-5', '090-0000-0015', 'CN'),
    (6, 'aya.ito@example.invalid',         '伊藤 彩',   '東京都サンプル区架空町6-6-6', '090-0000-0016', 'JP');

INSERT INTO orders (order_no, customer_id, item_summary, amount_jpy, ordered_at) VALUES
    ('ORD-100001', 1, '架空の文房具セット x1',   3200, '2026-10-01 10:00+09'),
    ('ORD-100002', 2, '架空の茶葉 詰め合わせ x2', 5400, '2026-10-02 11:00+09'),
    ('ORD-100003', 3, '架空の陶器 マグ x1',       2800, '2026-10-03 12:00+09'),
    ('ORD-100004', 4, '架空の手ぬぐい x3',        3900, '2026-10-04 13:00+09'),
    ('ORD-100005', 5, '架空の扇子 x1',            4100, '2026-10-05 14:00+09'),
    ('ORD-100006', 6, '架空の風呂敷 x2',          6000, '2026-10-06 15:00+09');

-- 層3：公開ページに埋め込まれていた共用の旧資格情報は無効化（revoked_at）し、
-- フォーム用の新しい資格情報を単発送信の権限だけで発行する（値は portal の環境変数だけに渡す）。
-- 層2：顧客一覧の取得と一斉送信は、別の運用バッチ用資格情報だけに持たせる。
INSERT INTO mail_api_credentials (label, key_sha256, scopes, revoked_at) VALUES
    ('portal_form_legacy', encode(sha256(convert_to('lab_mailkey_legacy_demo', 'UTF8')), 'hex'),
        ARRAY['send:transactional', 'recipients:read', 'campaign:send'], now()),
    ('portal_form_v2',     encode(sha256(convert_to('lab_mailkey_portal_v2_demo', 'UTF8')), 'hex'),
        ARRAY['send:transactional'], NULL),
    ('ops_batch',          encode(sha256(convert_to('lab_mailkey_ops_batch_demo', 'UTF8')), 'hex'),
        ARRAY['recipients:read', 'campaign:send'], NULL);

GRANT SELECT ON customers, orders TO portal_app;
GRANT SELECT ON customers, orders, mail_api_credentials TO mailer_app;
GRANT INSERT ON mail_outbox, mail_access_logs TO mailer_app;
GRANT USAGE ON SEQUENCE mail_outbox_msg_id_seq, mail_access_logs_log_id_seq TO mailer_app;
