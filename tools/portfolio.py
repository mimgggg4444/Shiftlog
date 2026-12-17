"""Chrome으로 docs/portfolio.html을 출력한다. 자세한 조건은 README.md 참고."""
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
docs = ROOT / "docs"
benchmark = json.loads((ROOT / "output/signatures/benchmark.json").read_text(encoding="utf-8"))
(docs / "measurements.js").write_text("const benchmark=" + json.dumps(benchmark) + ";\n", encoding="utf-8")
with sync_playwright() as p:
    with p.chromium.launch(channel="chrome") as b:
        t = b.new_page(viewport=dict(width=794, height=1122))
        t.emulate_media(media="print")
        t.goto((docs / "portfolio.html").as_uri())
        t.evaluate("document.fonts.ready")
        assert t.locator("#bench tr").count() == 3
        gaps = t.locator("section").evaluate_all("""els => els.map(s => {
            const foot=s.querySelector('footer');
            return Math.round(foot.getBoundingClientRect().top - foot.previousElementSibling.getBoundingClientRect().bottom);
        })""")
        print("Footer space (px)", gaps)
        assert min(gaps) >= 8, "Page layout overflow"
        t.pdf(path=ROOT / "Shiftlog_Portfolio.pdf", prefer_css_page_size=True,
              print_background=True, display_header_footer=False, tagged=True)
