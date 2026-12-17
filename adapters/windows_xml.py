"""로컬에 저장한 Windows 보안 감사 이벤트 XML을 Shiftlog 형식으로 변환한다."""

import argparse
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


MAX_BYTES = 2 * 1024 * 1024
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
KST = timezone(timedelta(hours=9))
ACTIONS = {"4624": ("login_ok", "성공"), "4625": ("login_fail", "실패")}
FIELDS = {"TargetUserName", "TargetDomainName", "SubjectUserName", "IpAddress", "LogonType"}


def _one(node, tag):
    matches = node.findall(NS + tag)
    if len(matches) != 1:
        raise ValueError(f"{tag} 요소가 정확히 하나여야 합니다.")
    return matches[0]


def _kst(raw):
    # Windows 시각의 소수점 이하 최대 9자리를 Python의 6자리까지 보존한다.
    parts = re.fullmatch(r"([0-9T:-]{19})(?:\.([0-9]{1,9}))?Z", raw)
    if not parts:
        raise ValueError("UTC SystemTime이 필요합니다.")
    dt = datetime.strptime(parts[1], "%Y-%m-%dT%H:%M:%S")
    fraction = int((parts[2] or "")[:6].ljust(6, "0"))
    return dt.replace(microsecond=fraction, tzinfo=timezone.utc).astimezone(KST).isoformat()


def _normalize(event):
    system = _one(event, "System")
    code = _one(system, "EventID").text
    if (code not in ACTIONS or _one(system, "Channel").text != "Security"
            or _one(system, "Provider").get("Name") != "Microsoft-Windows-Security-Auditing"):
        raise ValueError("Security 채널의 4624, 4625 감사 이벤트만 지원합니다.")
    host = (_one(system, "Computer").text or "").lower()
    record = _one(system, "EventRecordID").text or ""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,252}", host) or not re.fullmatch(r"[0-9]{1,20}", record):
        raise ValueError("Computer 또는 EventRecordID가 잘못되었습니다.")
    when = _kst(_one(system, "TimeCreated").get("SystemTime", ""))
    data = {}
    for item in _one(event, "EventData").findall(NS + "Data"):
        name = item.get("Name")
        if name not in FIELDS:
            continue
        text = (item.text or "").strip()
        if name in data or len(item) or not text.isprintable() or len(text) > 256:
            raise ValueError(f"{name} 필드가 중복되었거나 잘못되었습니다.")
        data[name] = text
    user = data.get("TargetUserName", "")
    domain = data.get("TargetDomainName", "")
    if user in ("", "-") or data.get("LogonType") != "3":
        raise ValueError("대상 계정이 기록된 유형 3 네트워크 로그온만 지원합니다.")
    if domain not in ("", "-"):
        user = domain + "\\" + user
    ip = ip_address(data.get("IpAddress", ""))
    ip = getattr(ip, "ipv4_mapped", None) or ip
    action, result = ACTIONS[code]
    return dict(id=f"W-{host}-{record}", ts=when, source="Windows", action=action,
                user=user.casefold(), host=host, ip=str(ip), actor=data.get("SubjectUserName") or "-",
                detail=f"{code} · 네트워크 로그온 {result} (유형 3)")


def parse_xml(payload: bytes) -> list[dict]:
    if len(payload) > MAX_BYTES:
        raise ValueError("입력 파일은 최대 2 MiB입니다.")
    text = payload.decode("utf-8-sig")
    # 제한된 실습 형식만 허용한다. 파서 진입 전에 선언문과 엔터티 참조를 차단한다.
    if "\0" in text or "<!" in text or "&" in text:
        raise ValueError("NUL, DTD, 주석, CDATA, 엔터티는 허용하지 않습니다.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        raise ValueError("올바른 XML이 아닙니다.") from error
    events = list(root) if root.tag in ("Events", NS + "Events") else [root]
    if not events or any(event.tag != NS + "Event" for event in events):
        raise ValueError("Windows Event 단일 문서 또는 Events 묶음이 필요합니다.")
    rows = [_normalize(event) for event in events]
    if len({row["id"] for row in rows}) != len(rows):
        raise ValueError("동일한 컴퓨터에서 EventRecordID가 중복되었습니다.")
    return rows


def read_xml(path):
    with Path(path).open("rb") as stream:
        return parse_xml(stream.read(MAX_BYTES + 1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xml", type=Path)
    args = parser.parse_args()
    try:
        events = read_xml(args.xml)
    except (OSError, ValueError, OverflowError) as error:
        parser.error(str(error))
    for row in events:
        sys.stdout.buffer.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8"))
