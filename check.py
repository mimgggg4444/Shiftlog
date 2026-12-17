"""소스 테스트, 동봉 서명, 이관 증빙을 검증한다. 키나 보고서를 교체하지 않는다."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).resolve().parent
LOG = []


def run(*args):
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, "-B", *args], cwd=BASE, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
    command = " ".join(args)
    if "--openssl" in args:
        command = command.split("--openssl")[0] + "--openssl <local executable>"
    entry = f"$ python {command}\n{result.stdout.strip()}\n"
    LOG.append(entry)
    print(entry)
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", action="store_true", help="Playwright 및 Chrome 필요")
    parser.add_argument("--openssl", help="교차 검증에 사용할 OpenSSL CLI 경로")
    parser.add_argument("--record", action="store_true", help="검증 기록을 output/checks.txt에 저장")
    args = parser.parse_args()
    for folder in ["tests", "adapters", "migration", "migration/bridge"]:
        run("-m", "unittest", "discover", "-s", folder, "-v")
    report = "output/handover.md"
    for policy in ("legacy", "dual", "pqc"):
        run("migration/verify.py", report, f"output/signatures/{policy}.json",
            "output/signatures/trust", "--policy", policy)
    run("migration/verify.py", report, "output/signatures/legacy.sig",
        "output/signatures/trust", "--policy", "legacy", "--raw-legacy")
    run("migration/bridge/migrate.py", report, "output/bridge/old/legacy.sig",
        "output/bridge/old/rsa.pem", "output/bridge/new", "--audit", "output/bridge/new/trust")
    if args.openssl:
        run("migration/interop.py", report, "output/signatures", "output/signatures/trust",
            "--openssl", args.openssl)
    if args.browser:
        run("tools/ui_check.py")
    if args.record:
        (BASE / "output/checks.txt").write_text("\n".join(LOG), encoding="utf-8", newline="\n")
    print("PASS")
