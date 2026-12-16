import json
import os
import pwd
import sys
from pathlib import Path
from email import policy
from email.parser import BytesParser


def main():
    # プログラムを実行しているユーザーを取得
    account = pwd.getpwuid(os.geteuid())

    if account.pw_name == "root":
        sys.exit("rootでは実行しないでください")

    username = account.pw_name
    maildir = Path(account.pw_dir) / "Maildir"

    errors = 0

    # 新着メールと既読メールを確認
    for folder_name in ("new", "cur"):
        folder = maildir / folder_name

        if not folder.is_dir():
            continue

        for mail_path in sorted(folder.iterdir()):
            if not mail_path.is_file():
                continue

            try:
                # メールファイルを読み込む
                with mail_path.open("rb") as f:
                    msg = BytesParser(
                        policy=policy.default
                    ).parse(f)

                # メール本文を取得
                part = msg.get_body(
                    preferencelist=("plain", "html")
                )

                body = part.get_content() if part else ""

                if isinstance(body, bytes):
                    body = body.decode(
                        "utf-8", errors="replace"
                    )

                # メール情報をJSON形式で出力
                data = {
                    "username": username,
                    "source_file": mail_path.name.split(":2,", 1)[0],
                    "sender": str(msg.get("From", ""))[:255],
                    "recipient": str(msg.get("To", ""))[:255],
                    "subject": str(msg.get("Subject", ""))[:255],
                    "body": body
                }

                print(json.dumps(data, ensure_ascii=False))

            except Exception as e:
                errors += 1
                print(
                    f"読み取りエラー: {mail_path.name}: {e}",
                    file=sys.stderr
                )

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
