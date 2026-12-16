import grp
import subprocess
import sys

GROUP = "phishing-users"
SCRIPT = "/usr/local/lib/phishing-mail/auto_save_mail_multi.py"


def main():
    users = sorted(set(grp.getgrnam(GROUP).gr_mem))

    if not users:
        print("検知対象ユーザーが登録されていません")
        return

    print(f"検知対象ユーザー数: {len(users)}", flush=True)

    success = 0
    errors = 0

    for username in users:
        print(f"\n=== {username} の処理開始 ===", flush=True)

        result = subprocess.run([
            "/usr/bin/flock",
            f"/root/phishing-{username}.lock",
            "/usr/bin/python3",
            SCRIPT,
            "--user",
            username
        ])

        if result.returncode == 0:
            success += 1
        else:
            errors += 1
            print(
                f"処理失敗: {username}",
                file=sys.stderr
            )

    print("\n=== 全ユーザー処理完了 ===")
    print(f"対象: {len(users)}人")
    print(f"成功: {success}人")
    print(f"失敗: {errors}人")

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
