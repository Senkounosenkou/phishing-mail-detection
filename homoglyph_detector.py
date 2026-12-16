import unicodedata
import idna
import ipaddress
from urllib.parse import urlsplit
from email.utils import parseaddr


def get_script(char: str) -> str:
    """
    Unicodeの文字情報から文字体系を判定する。
    """
    name = unicodedata.name(char, "")

    scripts = [
        "LATIN",
        "CYRILLIC",
        "GREEK",
        "ARABIC",
        "HEBREW",
        "ARMENIAN",
        "GEORGIAN",
        "HIRAGANA",
        "KATAKANA",
        "CJK"
    ]

    for script in scripts:
        if script == "CJK":
            if "CJK" in name or "IDEOGRAPH" in name:
                return script
        elif script in name:
            return script

    return "COMMON"


def extract_domain(raw_input: str) -> str:
    """
    URLまたはメールアドレスからドメインを抽出する。
    """
    raw_input = raw_input.strip()

    if not raw_input:
        raise ValueError("入力が空です")

    if "@" in raw_input and "://" not in raw_input:
        _, address = parseaddr(raw_input)
        if "@" not in address:
            raise ValueError("メールアドレスの形式が不正です")
        domain = address.rsplit("@", 1)[1]
    else:
        if "://" not in raw_input:
            raw_input = "http://" + raw_input

        parsed = urlsplit(raw_input)
        domain = parsed.hostname

        if not domain:
            raise ValueError("ドメインを抽出できません")

    domain = domain.rstrip(".")

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IPアドレスは対象外です")

    return domain


def decode_domain(domain: str) -> str:
    """
    Punycode形式のドメインをUnicodeに変換する。
    """
    try:
        return idna.decode(domain)
    except idna.IDNAError:
        raise ValueError("ドメインのUnicode変換に失敗しました")


def detect_homoglyph(raw_input: str) -> dict:
    """
    ドメインに含まれる文字体系の混在を検出し、危険度を評価する。
    """
    domain = extract_domain(raw_input)
    decoded_domain = decode_domain(domain)

    detected_scripts = set()
    detected_chars = []

    for char in decoded_domain:
        script = get_script(char)
        if script != "COMMON":
            detected_scripts.add(script)
            detected_chars.append({
                "char": char,
                "unicode": f"U+{ord(char):04X}",
                "script": script,
                "name": unicodedata.name(char, "UNKNOWN")
            })

    scripts_list = sorted(detected_scripts)
    reasons = []

    if "LATIN" in detected_scripts and len(detected_scripts) > 1:
        reasons.append("ラテン文字と異なる文字体系が混在しています")
    elif len(detected_scripts) > 1:
        reasons.append("複数の文字体系が混在しています")

    if reasons:
        risk_level = "HIGH"
        is_suspicious = True
    elif detected_scripts:
        risk_level = "LOW"
        is_suspicious = False
        reasons.append("文字体系の混在は検出されませんでした")
    else:
        risk_level = "LOW"
        is_suspicious = False
        reasons.append("対象となる文字体系の混在は検出されませんでした")

    return {
        "target": raw_input,
        "original_domain": domain,
        "decoded_domain": decoded_domain,
        "is_suspicious": is_suspicious,
        "risk_level": risk_level,
        "detected_scripts": scripts_list,
        "detected_chars": detected_chars,
        "reasons": reasons
    }


def check_homoglyph_safe(target: str, target_type: str) -> dict:
    """
    エラー時（IPアドレスなど）でも処理を止めずに結果を返すラッパー関数
    """
    try:
        res = detect_homoglyph(target)
        res["target_type"] = target_type
        return res
    except ValueError as e:
        return {
            "target": target,
            "target_type": target_type,
            "is_suspicious": False,
            "risk_level": "SKIPPED",
            "reasons": [str(e)]
        }