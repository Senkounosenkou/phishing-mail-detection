"""Bonsai AIによる新着メールの自動判定。

既存の ai_db_bridge_json.py と main.py と同じフォルダーに置く。

Windows PowerShell:
  python -m pip install keyring
  python ai_auto_watch.py --setup   # 初回設定（既存のメールは自動判定しない）
  python ai_auto_watch.py --once    # 新着メール1件だけチェックして終了
  python ai_auto_watch.py --watch   # 60秒間隔で常時監視（Ctrl+Cで停止）

新着メール: --setup 実行時の最大 email_id より大きく、ai_result に
まだ1件も判定結果がないメール。失敗記録も再実行の対象から除外するので、
原因を確認してから手動で再判定すること。

DBの認証情報はWindows Credential Manager（keyring）へ格納し、
IPアドレスと開始時のメールIDだけを設定ファイルに格納する。
"""

import argparse
from contextlib import contextmanager
import getpass
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys
import time
from urllib import request

import pymysql
from pymysql.cursors import DictCursor

# 既に動作確認済みの判定・JSON保存処理を再利用する。
from ai_db_bridge_json import analyze_and_record, fetch_email
from main import LLAMA_URL

DB_USER = "ai_detector"
DATABASE = "phishing-mail-db"
CREDENTIAL_SERVICE = "phishing-mail-ai-auto"
POLL_SECONDS = 60
STATE_DIR = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "PhishingMailAI"
CONFIG_PATH = STATE_DIR / "config.json"
LOCK_PATH = STATE_DIR / "auto_watch.lock"
LOG_PATH = STATE_DIR / "auto_watch.log"
logger = logging.getLogger("phishing-mail-ai")


def prepare_logging():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        file_handler = RotatingFileHandler(
            LOG_PATH, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)
        output_handler = logging.StreamHandler(sys.stdout)
        output_handler.setFormatter(fmt)
        logger.addHandler(output_handler)


def get_keyring():
    try:
        import keyring
        return keyring
    except ImportError as exc:
        raise RuntimeError(
            "keyringがありません。先に python -m pip install keyring を実行してください。"
        ) from exc


def get_host_input():
    entered = input("MySQLが動いているWindows PCの現在のIPv4: ").strip()
    try:
        return str(ipaddress.IPv4Address(entered))
    except ValueError as exc:
        raise ValueError("IPv4アドレスだけを入力してください（余分な記号は不要）。") from exc


def connect_db(host, password):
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


def save_config(config):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


def load_config():
    if not CONFIG_PATH.is_file():
        raise RuntimeError("初期設定がありません。先に python ai_auto_watch.py --setup を実行してください。")
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        result = json.load(f)
    if not isinstance(result.get("start_email_id"), int) or not result.get("db_host"):
        raise ValueError("設定ファイルが正しくありません。")
    return result


def get_saved_password():
    password = get_keyring().get_password(CREDENTIAL_SERVICE, DB_USER)
    if not password:
        raise RuntimeError(
            "Windowsの資格情報にAI用MySQLパスワードが見つかりません。"
            "初期設定と同じWindowsユーザーで実行してください。"
        )
    return password


def setup():
    if CONFIG_PATH.exists():
        print(f"既に初期設定済みです: {CONFIG_PATH}")
        print("開始IDを誤って更新しないため、初期設定は繰り返しません。")
        return 1
    host = get_host_input()
    password = getpass.getpass("ai_detectorのパスワード（画面には表示されません）: ")
    conn = connect_db(host, password)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COALESCE(MAX(email_id), 0) AS newest FROM emails")
            baseline = int(cur.fetchone()["newest"])
    finally:
        conn.close()
    keyring = get_keyring()
    keyring.set_password(CREDENTIAL_SERVICE, DB_USER, password)
    if keyring.get_password(CREDENTIAL_SERVICE, DB_USER) != password:
        raise RuntimeError("Windows資格情報へのパスワード保存を確認できませんでした。")
    save_config({"db_host": host, "start_email_id": baseline})
    print("初期設定が完了しました。")
    print(f"新着の判定対象: email_id > {baseline}（設定以前のメールは対象外）")
    print("パスワードは設定ファイルに保存せずWindows資格情報に保存しました。")
    return 0


def update_host():
    config = load_config()
    new_host = get_host_input()
    password = get_saved_password()
    conn = connect_db(new_host, password)
    conn.close()
    config["db_host"] = new_host
    save_config(config)
    print("接続先IPアドレスを更新しました。判定開始IDは変更していません。")
    return 0


def model_is_running():
    # LLAMA_URL='http://127.0.0.1:9931/v1/chat/completions' を想定。
    models_url = LLAMA_URL.split("/v1/", 1)[0] + "/v1/models"
    try:
        with request.urlopen(models_url, timeout=5) as response:
            return response.status == 200
    except Exception:
        return False


def process_once(config, password):
    """DBから未処理の新着メールを1件処理。モデル停止時は記録せず次回に回す。"""
    conn = connect_db(config["db_host"], password)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT e.email_id
                  FROM emails AS e
                 WHERE e.email_id > %s
                   AND NOT EXISTS (
                       SELECT 1 FROM ai_result AS a WHERE a.email_id = e.email_id
                   )
                 ORDER BY e.email_id ASC
                 LIMIT 1
                """,
                (config["start_email_id"],),
            )
            candidate = cur.fetchone()
        if candidate is None:
            logger.info("新着の未判定メールはありません。")
            return 0

        email_id = int(candidate["email_id"])
        if not model_is_running():
            logger.warning("Bonsai AIに接続できないため、email_id=%d は次回に持ち越します。", email_id)
            return 1

        row, urls = fetch_email(conn, email_id)
        if row is None:
            logger.warning("メールが見つかりません: email_id=%d", email_id)
            return 1
        logger.info("新着メールを判定します: email_id=%d、URL件数=%d", email_id, len(urls))
        status = analyze_and_record(conn, row, urls)
        if status == 0:
            logger.info("AI判定・JSON保存完了: email_id=%d", email_id)
        else:
            logger.error("AI判定失敗をDBへ記録: email_id=%d。再試行は手動で行ってください。", email_id)
        return status
    finally:
        conn.close()


@contextmanager
def single_instance():
    """多重起動による同じメールの二重判定を防ぐ（Windows / POSIX）。"""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(LOCK_PATH, "a+b") as lock:
        lock.seek(0, os.SEEK_END)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RuntimeError("自動判定プログラムは既に起動中です。") from exc
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise RuntimeError("自動判定プログラムは既に起動中です。") from exc
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def main():
    parser = argparse.ArgumentParser(description="MySQL新着メール→Bonsai AI→JSON自動保存")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--setup", action="store_true", help="初回設定。現時点の最新IDを基準にする")
    mode.add_argument("--once", action="store_true", help="未判定の新着メールを最大1件処理")
    mode.add_argument("--watch", action="store_true", help="新着を60秒ごとに継続監視")
    mode.add_argument("--update-host", action="store_true", help="MySQL側のIP変更時に更新")
    args = parser.parse_args()
    prepare_logging()
    if args.setup:
        return setup()
    if args.update_host:
        return update_host()
    config = load_config()
    password = get_saved_password()
    with single_instance():
        if args.once:
            return process_once(config, password)
        logger.info("新着メールの自動監視を開始しました。確認間隔: %d秒", POLL_SECONDS)
        logger.info("開始ID: %d。Ctrl+Cで監視を終了します。", config["start_email_id"])
        try:
            while True:
                # IP変更に対応できるよう、1サイクルごとに設定を読む。
                config = load_config()
                try:
                    process_once(config, password)
                except Exception as exc:
                    logger.error("自動監視中のエラー: %s（次回再試行）", exc)
                time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            logger.info("監視を終了しました。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"エラー: {exc}", file=sys.stderr)
        sys.exit(1)
