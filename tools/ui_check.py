"""동봉된 HTML의 동작을 Chrome으로 검사하고 대표 화면을 갱신한다."""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
URL = (ROOT / "Shiftlog.html").as_uri()


def check(browser):
    t = browser.new_page(viewport={"width": 1440, "height": 960}, accept_downloads=True)
    errors, requests = [], []
    t.on("pageerror", lambda err: errors.append(str(err)))
    t.on("request", lambda r: requests.append(r.url) if not r.url.startswith(("file:", "blob:")) else None)
    t.set_default_timeout(5000)
    t.goto(URL)
    t.locator("#work").wait_for()
    t.screenshot(path=ROOT / "docs/console.png")
    click = lambda act, v: t.locator(f'[data-act="{act}"][data-value="{v}"]').first.click()
    assert t.locator(".alerts tbody tr").count() == 13
    assert "CHG-1817" in t.inner_text("#detail")
    click("filter", "P1")
    assert t.locator(".alerts tbody tr").count() == 7
    click("raw", "E1159")
    assert "mfa_reset" in t.inner_text("dialog")
    t.locator('dialog [data-act="pivot"][data-value="min.choi"]').click()
    assert t.locator("#results tbody tr").count() == 5
    t.select_option("#source", "Windows")
    assert t.locator("#results tbody tr").count() == 2
    t.fill("#query", "E0027")
    assert t.locator("#results tbody tr").count() == 1
    with t.expect_download() as dl:
        click("jsonl", "")
    assert "E0027" in dl.value.path().read_text(encoding="utf-8")
    click("clearsearch", "")
    t.locator('[data-act="next"]').click()
    assert "2 / 48" in t.inner_text("#results")
    click("nav", "home")
    click("related", "R03-E1176")
    t.select_option("#verdict", "상위 보고")
    click("save", "R03-E1176")
    assert t.evaluate("document.activeElement.id") == "note"
    t.fill("#note", "승인 행위자 불일치 <img src=x> 미확정")
    t.click("#export")
    assert "저장하지 않은" in t.inner_text("#modal")
    t.locator('dialog [data-act="close"]').first.click()
    t.fill("#owner", "당직 분석자")
    t.fill("#next", "18:15 위임 여부 재확인")
    click("save", "R03-E1176")
    t.evaluate("window.print=()=>{}")
    click("printForm", "R03-E1176")
    t.fill("#author", "검토자")
    click("printCase", "R03-E1176")
    assert "검토자" in t.text_content("#casePrint")
    assert t.locator("#casePrint img").count() == 0
    t.evaluate("window.dispatchEvent(new Event('afterprint'))")
    t.reload()
    click("nav", "report")
    assert "당직 분석자" in t.inner_text("#page")
    assert t.locator("#page img").count() == 0
    with t.expect_download() as dl:
        t.click("#export")
    assert "18:15 위임" in dl.value.path().read_text(encoding="utf-8")
    with t.expect_download() as dl:
        click("original", "")
    assert dl.value.path().read_bytes() == (ROOT / "output/handover.md").read_bytes()
    click("nav", "rules")
    assert "61.1%" in t.inner_text("#page") and "84.6%" in t.inner_text("#page")
    click("nav", "sql")
    click("sql", "3")
    assert "1860" in t.inner_text("#page")
    click("nav", "ops")
    assert "203[.]0[.]113[.]94" in t.inner_text("#page") and "T1505.003" in t.inner_text("#page")
    click("opsTab", "sigma")
    click("ruleIdx", "4")
    assert "Splunk SPL" in t.inner_text("#page") and "w01_sqli_response_anomaly.yml" in t.inner_text("#page")
    click("opsTab", "ioc")
    assert "203[.]0[.]113[.]87" in t.inner_text("#page")
    click("opsTab", "sop")
    assert "교대 시작" in t.inner_text("#page")
    click("opsTab", "waf")
    click("nav", "key")
    assert "5,210" in t.inner_text("#page")
    click("nav", "learn")
    for key in (1, 0, 2, 1, 1, 0):
        t.locator(f'button[data-act="answer"][data-value="{key}"]:enabled').click()
    assert "6 / 6 정답" in t.inner_text("#page")
    t.click('aside [data-act="reset"]')
    click("confirmReset", "")
    click("nav", "report")
    assert "당직 분석자" not in t.inner_text("#page")
    for w in (390, 768, 1280, 1440):
        t.set_viewport_size(dict(width=w, height=880))
        for tab in ("home", "search", "report", "rules", "sql", "ops", "key", "learn"):
            click("nav", tab)
            overflow = t.evaluate("document.documentElement.scrollWidth - innerWidth")
            assert overflow <= 1, (w, tab, overflow)
    assert not errors and not requests, (errors, requests)
    print("PASS Chrome", browser.version, "8 views / 4 widths / local workflow / 0 external requests")
    click("nav", "home")
    click("alert", "R03-E1011")
    t.select_option("#verdict", "상위 보고")
    t.fill("#note", """사실  |  iam-01에서 ops.temp가 si.na 계정에 백업 관리자 역할을 부여했다. CHG-1816의 대상, 행위, 작업자, 호스트, IP는 모두 일치하지만 실제 변경은 승인 종료 후 1분 8초 뒤에 발생했다.

판단  |  유효 기간 밖의 관리자 권한 변경이므로 자동 종결하지 않는다. 작업 지연과 비인가 변경이 모두 가능하다. 작업 요청 시각과 실제 반영 시각이 다를 수 있으므로 큐 지연과 시스템 시각 오차도 확인해야 한다.

범위  |  현재 자료만으로 백업 데이터의 열람 또는 반출 여부를 알 수 없다. 원본 권한 변경 로그, 승인서 버전 및 후속 관리자 활동 기록을 보존한다.""")
    t.fill("#owner", "IAM 당직자 · 2차 관제 분석자")
    t.fill("#next", "15:45 KST까지 연장 승인과 배치 실행 이력을 대조한다. 미승인으로 확인되면 업무 영향과 책임자 승인을 검토해 권한 회수를 요청하고, 결과와 남은 불확실성을 다음 교대에 전달한다.")
    click("save", "R03-E1011")
    t.evaluate("window.print=()=>{}")
    click("printForm", "R03-E1011")
    t.fill("#author", "모의 사례 · 작성 예시")
    click("printCase", "R03-E1011")
    t.pdf(path=ROOT / "docs/Case_Example.pdf", prefer_css_page_size=True, print_background=True)
    t.close()


if __name__ == "__main__":
    with sync_playwright() as p:
        with p.chromium.launch(channel="chrome", headless=True) as browser:
            check(browser)
