"""MySQLのBonsai AI判定結果を列とresult_json（理由込み）に保存する。

友達のWindows PCで既存のmain.pyと同じフォルダーに置く。
まず: python ai_db_bridge_json.py --backfill-json  (既存結果のJSON補完、AI推論なし)
次に: python ai_db_bridge_json.py --check --email-id 118 (読み取りのみ)
将来: python ai_db_bridge_json.py --email-id 118 (AI再判定・DBへ記録)
"""

import argparse
import getpass
import json
import sys
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pymysql
from pymysql.cursors import DictCursor

# 同じフォルダーにある既存のBonsai AI判定ロジックを再利用
from main import MAX_BODY_LENGTH, analyze_mail, check_homoglyph_safe

DATABASE = "phishing-mail-db"
DB_USER = "ai_detector"
JST = timezone(timedelta(hours=9))


def jst_for_mysql():
    """MariaDB DATETIMEにはJSTの時刻をタイムゾーンなしで保存。"""
    return datetime.now(JST).replace(tzinfo=None)


def connect_db():
    host = input("MySQLが動いているWindows PCのIPv4アドレス: ").strip()
    if not host:
        raise ValueError("IPアドレスを入力してください。")
    password = getpass.getpass("ai_detectorのパスワード: ")
    return pymysql.connect(
        host=host,
        port=3306,
        user=DB_USER,
        password=password,
        database=DATABASE,
        charset="utf8mb4",
        cursorclass=DictCursor,
        connect_timeout=10,
        read_timeout=30,
        write_timeout=30,
        autocommit=False,
    )


def fetch_email(conn, email_id=None):
    """指定したメール、またはまだ成功結果のない最新のメールを読む。"""
    with conn.cursor() as cur:
        if email_id is None:
            cur.execute(
                """
                SELECT e.email_id, e.sender, e.recipient, e.subject,
                       e.body, e.received_at
                  FROM emails AS e
                 WHERE NOT EXISTS (
                    SELECT 1 FROM ai_result AS a
                     WHERE a.email_id = e.email_id AND a.status = 'success'
                 )
                 ORDER BY e.email_id DESC
                 LIMIT 1
                """
            )
        else:
            cur.execute(
                """
                SELECT email_id, sender, recipient, subject, body, received_at
                  FROM emails WHERE email_id = %s
                """,
                (email_id,),
            )
        row = cur.fetchone()
        if row is None:
            return None, []
        cur.execute(
            "SELECT url FROM email_urls WHERE email_id = %s ORDER BY url_id",
            (row["email_id"],),
        )
        urls = list(dict.fromkeys(
            r["url"] for r in cur.fetchall() if r.get("url")
        ))
        return row, urls


def make_mail(row, urls):
    # DBには元の.emlヘッダー・添付情報を保存していないため推測しない。
    return {
        "mail_id": f"db-email-{row['email_id']}",
        "from": row["sender"] or "",
        "to": [row["recipient"]] if row["recipient"] else [],
        "subject": row["subject"] or "",
        "body": (row["body"] or "")[:MAX_BODY_LENGTH],
        "received_at": str(row["received_at"] or ""),
        "urls": urls,
        "attachments": [],
        "authentication": {
            "authentication_results": [],
            "spf": "unknown",
            "dkim": "unknown",
            "dmarc": "unknown",
        },
        "data_limitations": (
            "元の.emlファイルを参照していないため、認証結果・添付ファイル情報は未取得。"
            "添付ファイルが存在しないことや認証が失敗したことを意味しない。"
        ),
    }


JSON_ARRAY_FIELDS = ("reasons", "detected_urls", "recommendations", "homoglyph_checks")
RESULT_FIELDS = (
    "status", "judgment", "risk_score", "confidence", *JSON_ARRAY_FIELDS,
    "started_at", "completed_at", "processing_time_seconds",
    "error_code", "error_message",
)


def json_serializer(value):
    """日時やMariaDBのDECIMALもJSONに正しく格納する。"""
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError(f"JSONに変換できない型です: {type(value)}")


def make_result_json(result_id, email_id, result):
    """判定理由・URLごとの理由を含む完全な結果JSONを作る。"""
    payload = {"result_id": result_id, "email_id": email_id}
    payload.update({key: result[key] for key in RESULT_FIELDS})
    # プロンプトインジェクション検知結果
    payload["prompt_injection"] = result.get("prompt_injection")
    return json.dumps(payload, ensure_ascii=False, default=json_serializer)


def insert_result(conn, email_id, result):
    """個別の列と全体JSONを1トランザクションで保存する。"""
    sql = """
        INSERT INTO ai_result (
            email_id, status, judgment, risk_score, confidence,
            reasons, detected_urls, recommendations, homoglyph_checks,
            started_at, completed_at, processing_time_seconds,
            error_code, error_message
        ) VALUES (
            %s, %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s
        )
    """

    def json_field(name):
        return json.dumps(result[name], ensure_ascii=False)

    values = (
        email_id,
        result["status"],
        result["judgment"],
        result["risk_score"],
        result["confidence"],
        json_field("reasons"),
        json_field("detected_urls"),
        json_field("recommendations"),
        json_field("homoglyph_checks"),
        result["started_at"],
        result["completed_at"],
        result["processing_time_seconds"],
        result["error_code"],
        result["error_message"],
    )
    with conn.cursor() as cur:
        cur.execute(sql, values)
        result_id = cur.lastrowid
        # 先にIDを取得してから同一トランザクションでJSONを追記する。
        cur.execute(
            "UPDATE ai_result SET result_json = %s WHERE result_id = %s",
            (make_result_json(result_id, email_id, result), result_id),
        )
    conn.commit()
    return result_id


def backfill_json(conn):
    """既存の結果をAIで再判定せず、保存済みの理由からJSONを作成する。"""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT result_id, email_id, " + ", ".join(RESULT_FIELDS)
            + " FROM ai_result WHERE result_json IS NULL ORDER BY result_id"
        )
        rows = cur.fetchall()
        updated = 0
        for row in rows:
            result = {name: row[name] for name in RESULT_FIELDS}
            for name in JSON_ARRAY_FIELDS:
                raw = result[name]
                if raw is None:
                    result[name] = []
                elif isinstance(raw, (str, bytes)):
                    result[name] = json.loads(raw)
            full_json = make_result_json(row["result_id"], row["email_id"], result)
            updated += cur.execute(
                "UPDATE ai_result SET result_json = %s "
                "WHERE result_id = %s AND result_json IS NULL",
                (full_json, row["result_id"]),
            )
    conn.commit()
    print(f"result_jsonを更新しました: {updated}件（AIの再判定なし）")
    return 0


def analyze_and_record(conn, row, urls):
    email_id = row["email_id"]
    started_at = jst_for_mysql()
    started_timer = time.perf_counter()
    try:
        mail = make_mail(row, urls)
        checks = [check_homoglyph_safe(url, "url") for url in urls]
        mail["homoglyph_checks"] = checks
        print("Bonsai AIで分析しています（メール1件）...")
        ai = analyze_mail(mail)
        result = {
            "status": "success",
            "judgment": ai["judgment"],
            "risk_score": ai["risk_score"],
            "confidence": ai["confidence"],
            "reasons": ai["reasons"],
            "detected_urls": ai["detected_urls"],
            "recommendations": ai["recommendations"],
            "homoglyph_checks": checks,
            "prompt_injection": mail.get("prompt_injection"),
            "error_code": None,
            "error_message": None,
        }
    except Exception as exc:
        result = {
            "status": "failed",
            "judgment": "unknown",
            "risk_score": None,
            "confidence": None,
            "reasons": [],
            "detected_urls": [],
            "recommendations": [],
            "homoglyph_checks": [],
            "prompt_injection": None,
            "error_code": "AI_ANALYSIS_ERROR",
            "error_message": str(exc)[:2000],
        }
    result["started_at"] = started_at
    result["completed_at"] = jst_for_mysql()
    result["processing_time_seconds"] = round(time.perf_counter() - started_timer, 2)
    result_id = insert_result(conn, email_id, result)
    print(f"保存結果: result_id={result_id}, email_id={email_id}, status={result['status']}")
    if result["status"] == "success":
        print(f"judgment={result['judgment']}, risk_score={result['risk_score']}")
    else:
        print(f"エラー: {result['error_message']}")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description="MySQL ↔ Bonsai AI の1件連携")
    parser.add_argument("--check", action="store_true", help="DB読み取りのみ。AI判定・DB書き込みなし")
    parser.add_argument("--email-id", type=int, help="対象メールのemail_idを指定")
    parser.add_argument("--backfill-json", action="store_true", help="既存のAI判定結果のJSONだけ補完")
    args = parser.parse_args()

    conn = connect_db()
    try:
        if args.backfill_json:
            return backfill_json(conn)
        row, urls = fetch_email(conn, args.email_id)
        if row is None:
            print("対象メールがありません（全件判定済み、または指定IDが存在しません）。")
            return 0
        print(f"取得成功: email_id={row['email_id']} / URL件数={len(urls)}")
        print(f"件名: {row['subject']}")
        if args.check:
            print("読み取りテスト完了。AI判定・DBへの書き込みは行っていません。")
            return 0
        return analyze_and_record(conn, row, urls)
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"処理を完了できませんでした: {exc}", file=sys.stderr)
        sys.exit(1)
