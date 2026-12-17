"""별도 정규화 로그의 로컬 분석. 기본 데모나 기준 정답은 변경하지 않는다."""
import argparse
from pathlib import Path
from shiftlog.pipeline import run

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("--changes", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="새 결과 폴더 경로")
    args = parser.parse_args()
    if args.out.exists():
        parser.error("기존 결과 보호를 위해 새 출력 경로를 지정하세요.")
    rows, _, baseline, alerts = run(args.events, args.changes, args.out)
    print(f"이벤트 {len(rows)}건 / 전체 경보 {len(baseline)}건 / 검토 대상 {len(alerts)}건")
