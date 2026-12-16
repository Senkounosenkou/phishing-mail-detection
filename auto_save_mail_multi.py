import argparse
import grp
import configparser
import json
import re
import subprocess
import sys

import pymysql

READER = "/usr/local/lib/phishing-mail/mail_reader.py"
CONFIG_FILE = "/etc/phishing-mail/db.ini"
USERS = tuple(grp.getgrnam("phishing-users").gr_mem)


def extract_urls(body):
    pattern = r'https?://[^\s<>"\']+'
    urls = []

    for match in re.findall(pattern, body, flags=re.I):
        url = match.rstrip(".,;:!?)]}")

        if url and len(url) <= 2048 and url not in urls:
            urls.append(url)

    return urls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--user",
        choices=USERS,
        required=True
    )
    args = parser.parse_args()
    username = args.user

    # 各ユーザー本人の権限でメールを取得
    result = subprocess.run(
        [
            "/usr/sbin/runuser",
            "-u", username,
            "--",
            "/usr/bin/python3",
            READER
        ],
        capture_output=True,
        text=True
    )

    if result.stderr:
        print(result.stderr, file=sys.stderr)

    # MySQL接続設定を読み込む
    config = configparser.ConfigParser(interpolation=None)

    if not config.read(CONFIG_FILE):
        sys.exit("MySQL設定ファイルが見つかりません")

    db = config["mysql"]

    connection = pymysql.connect(
        host=db["host"],
        port=db.getint("port"),
        user=db["user"],
        password=db["password"],
        database=db["database"],
        charset="utf8mb4",
        connect_timeout=10
    )

    saved_mails = 0
    saved_urls = 0
    errors = 0

    try:
        for line in result.stdout.splitlines():
            try:
                mail = json.loads(line)

                if mail["username"] != username:
                    raise ValueError("ユーザー名が一致しません")

                # 既存のmailtestデータとの重複を防ぐ
                original_file = mail["source_file"]

                if username == "mailtest":
                    source_file = original_file
                else:
                    source_file = f"{username}:{original_file}"

                if len(source_file) > 190:
                    raise ValueError("メール識別子が長すぎます")

                urls = extract_urls(mail["body"])
                new_mail = 0
                new_urls = 0

                with connection.cursor() as cursor:
                    # 既存メールを確認
                    cursor.execute(
                        """
                        SELECT email_id FROM emails
                        WHERE source_file = %s
                        LIMIT 1
                        """,
                        (source_file,)
                    )

                    row = cursor.fetchone()

                    if row:
                        email_id = row[0]
                    else:
                        # メールを登録
                        cursor.execute(
                            """
                            INSERT INTO emails
                            (sender, recipient, subject, body, source_file)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (
                                mail["sender"],
                                mail["recipient"],
                                mail["subject"],
                                mail["body"],
                                source_file
                            )
                        )

                        email_id = cursor.lastrowid
                        new_mail = 1

                    # URLを登録
                    for url in urls:
                        cursor.execute(
                            """
                            SELECT url_id FROM email_urls
                            WHERE email_id = %s AND url = %s
                            LIMIT 1
                            """,
                            (email_id, url)
                        )

                        if cursor.fetchone():
                            continue

                        cursor.execute(
                            """
                            INSERT INTO email_urls
                            (email_id, url, is_suspicious)
                            VALUES (%s, %s, NULL)
                            """,
                            (email_id, url)
                        )
                        new_urls += 1

                connection.commit()

                saved_mails += new_mail
                saved_urls += new_urls

            except Exception as e:
                connection.rollback()
                errors += 1
                print(f"メール処理エラー: {e}", file=sys.stderr)

    finally:
        connection.close()

    print(f"対象ユーザー: {username}")
    print(f"新規メール登録: {saved_mails}件")
    print(f"新規URL登録: {saved_urls}件")

    if errors or result.returncode != 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
