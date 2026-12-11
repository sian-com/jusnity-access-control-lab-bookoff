-- 教材用の架空データだけを入れる会員ポータル（実在の個人・企業・サービスとは関係ありません）

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE lab_members (
    member_no      INTEGER PRIMARY KEY,
    full_name      TEXT NOT NULL,
    nickname       TEXT NOT NULL,
    birth_date     DATE NOT NULL,
    gender         TEXT NOT NULL,
    occupation     TEXT NOT NULL,
    email          TEXT NOT NULL,
    phone          TEXT NOT NULL,
    postal_code    TEXT NOT NULL,
    address        TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    point_card_no  TEXT NOT NULL,
    member_status  TEXT NOT NULL CHECK (member_status IN ('active', 'withdrawn'))
);

-- 固定トークンは教材用のデモ値（本物の認証基盤の代わり）
CREATE TABLE lab_sessions (
    api_token  TEXT PRIMARY KEY,
    actor_ref  TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('member', 'staff')),
    member_no  INTEGER REFERENCES lab_members(member_no)
);

CREATE TABLE access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_ref       TEXT NOT NULL,
    endpoint_kind   TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    returned_count  INTEGER NOT NULL DEFAULT 0
);

INSERT INTO lab_members VALUES
 (100001, '山田 太郎', 'たろう', '1990-04-01', '男性', '会社員', 'taro.yamada@example.invalid',  '090-0000-0001', '000-0001', '東京都サンプル区サンプル町1-1', 'demo_hash_not_real_0001', 'PC-0000-0001', 'active'),
 (100002, '佐藤 花子', 'はなこ', '1992-08-15', '女性', '自営業', 'hanako.sato@example.invalid', '090-0000-0002', '000-0002', '東京都サンプル区サンプル町2-2', 'demo_hash_not_real_0002', 'PC-0000-0002', 'active'),
 (100003, '鈴木 一郎', 'いちろう', '1985-12-03', '男性', '公務員', 'ichiro.suzuki@example.invalid', '090-0000-0003', '000-0003', '東京都サンプル区サンプル町3-3', 'demo_hash_not_real_0003', 'PC-0000-0003', 'active'),
 (100004, '高橋 美咲', 'みさき', '1998-02-20', '女性', '学生',   'misaki.takahashi@example.invalid', '090-0000-0004', '000-0004', '東京都サンプル区サンプル町4-4', 'demo_hash_not_real_0004', 'PC-0000-0004', 'active'),
 (100005, '田中 健太', 'けんた', '1979-07-07', '男性', '会社員', 'kenta.tanaka@example.invalid', '090-0000-0005', '000-0005', '東京都サンプル区サンプル町5-5', 'demo_hash_not_real_0005', 'PC-0000-0005', 'active'),
 (100006, '伊藤 彩',   'あや',   '1995-10-10', '女性', 'その他', 'aya.ito@example.invalid',      '090-0000-0006', '000-0006', '東京都サンプル区サンプル町6-6', 'demo_hash_not_real_0006', 'PC-0000-0006', 'withdrawn');

INSERT INTO lab_sessions VALUES
 ('tok_member_taro',   'member:100001', 'member', 100001),
 ('tok_member_hanako', 'member:100002', 'member', 100002),
 ('tok_staff_ops',     'staff:ops01',   'staff',  NULL);

-- 権限：アプリ接続ロールに全表・全操作を許している（必要な操作に絞っていない）
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO portal_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO portal_app;
