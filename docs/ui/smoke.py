"""Run from repository root with Bun and Python Playwright available."""

from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright
import json, subprocess, os

out = Path(__file__).parent
transport = subprocess.Popen(
    ["bun", str(out / "transport.ts")],
    text=True,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
)
state = "preview"
errors = []


def send(url, method="GET", body=None):
    print(
        json.dumps(dict(url=url, method=method, body=body)),
        file=transport.stdin,
        flush=True,
    )
    return json.loads(transport.stdout.readline())


def serve(route):
    req = route.request
    parsed = urlparse(req.url)
    path = parsed.path
    if path.startswith("/api/"):
        if state == "partial" and path == "/api/pins":
            return route.fulfill(status=403, json={"error": "Access denied"})
        if state == "preview" and path == "/api/stream":
            return route.fulfill(
                content_type="text/event-stream",
                body="retry: 120000\nevent: ready\ndata: {}\n\n",
            )
        reply = send(
            path + ("?" + parsed.query if parsed.query else ""),
            req.method,
            req.post_data,
        )
        if path == "/api/stream":
            return route.fulfill(
                content_type="text/event-stream", body="retry: 120000\n" + reply["data"]
            )
        return route.fulfill(
            status=reply["status"], content_type="application/json", body=reply["data"]
        )
    root = Path(
        "apps/playground/public" if parsed.hostname == "lab.test" else "apps/studio"
    )
    route.fulfill(path=root / (path.lstrip("/") or "index.html"))


def check(page):
    assert page.evaluate("document.body.scrollWidth<=innerWidth")
    assert page.locator("img").count() == 0
    assert not page.evaluate(
        "Array.from(document.fonts).some(font=>font.status==='error')"
    )
    assert page.evaluate(
        "getComputedStyle(document.querySelector('button')).transitionDuration==='0s'"
    )


def snap(page, name, width, light=False):
    page.set_viewport_size({"width": width, "height": 900 if width == 1440 else 844})
    if light != (page.locator("html").get_attribute("data-theme") == "light"):
        page.click("#theme")
    page.evaluate("document.fonts.ready")
    check(page)
    page.screenshot(
        path=out / (name + str(width) + ("-light" if light else "") + ".png")
    )


def run(p):
    global state
    chrome = os.environ.get("CHROME_BIN")
    b = p.chromium.launch(
        executable_path=chrome,
        args=["--single-process", "--disable-gpu", "--no-zygote"] if chrome else [],
    )
    page = b.new_page(reduced_motion="reduce")
    page.set_default_timeout(3500)
    page.on(
        "console", lambda msg: errors.append(msg.text) if msg.type == "error" else None
    )
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.route("**/*", serve)
    page.goto("https://lab.test/")
    page.wait_for_selector("#chain.verified")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.matches('.skip:focus-visible')")
    page.keyboard.press("Enter")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.matches('button:focus-visible')")
    page.evaluate("scrollTo(0,0)")
    page.locator("h1").click()
    snap(page, "lab", 1440)
    snap(page, "lab", 390, True)
    for i in [0, 1, 2, 3]:
        page.locator(".encodings button").nth(i).click()
        page.wait_for_function(
            "v=>document.querySelector('#result').textContent.includes(v)",
            arg=["raw", "base64", "hex", "double_url"][i],
        )
        assert "Hydrated" in page.text_content("#result"), page.text_content("#result")
    page.click("#policy")
    assert page.evaluate("document.activeElement.closest('dialog') !== null")
    original = page.input_value("#toml")
    page.fill("#toml", "invalid")
    page.wait_for_selector("#parse.bad")
    page.fill(
        "#toml", original.replace("deny_hosts = [", 'deny_hosts = ["api.stripe.com", ')
    )
    page.wait_for_function(
        "()=>document.querySelector('#result').textContent.includes('explicit denylist')"
    )
    page.click("#reset")
    page.keyboard.press("Escape")
    page.wait_for_function(
        "()=>document.querySelector('#result').textContent.includes('Hydrated')"
    )

    def select(n, expected):
        page.locator("#choices button").nth(n).click()
        page.wait_for_function(
            "s=>document.querySelector('#result').innerText.toLowerCase().includes(s)",
            arg=expected,
        )
        check(page)

    select(1, "quarantined")
    assert len(page.locator("#result code").all()) == 2
    page.fill("#mutation", page.inner_text("#original"))
    page.click("#run")
    page.wait_for_function(
        "()=>!document.querySelector('#result').innerText.toLowerCase().includes('quarantined')"
    )
    select(2, "re-signed")
    sigs = page.locator("#result code").all_text_contents()
    assert len(sigs) == 2 and len(sigs[0]) == 64 and sigs[0] != sigs[1]
    page.fill("#aws", "https://storage.example/")
    page.click("#run")
    page.wait_for_selector("#result b.bad")
    select(3, "cross-origin")
    assert page.locator("#result b.bad").count() == 5
    select(4, "verified")
    page.click("#flip")
    page.click("#verify")
    page.wait_for_function(
        "()=>document.querySelector('#result').innerText.includes('seq=1')"
    )
    page.click("#run")
    page.wait_for_selector("#result b.good")
    events = json.loads(page.input_value("#json"))
    events[1]["summary"] = "<img src=x>"
    page.fill("#json", json.dumps(events))
    page.click("#verify")
    page.wait_for_function(
        "()=>document.querySelector('#result').innerText.includes('seq=2')"
    )
    page.wait_for_selector("#chain.verified")
    check(page)
    print(
        "All scenarios, policy changes, byte edits, live chain and keyboard entry passed.",
        flush=True,
    )
    held = []
    page.route("**/api/status", lambda route: held.append(route), times=1)
    page.goto("https://studio.test/")
    page.wait_for_selector("#refresh:disabled")
    assert "Loading events" in page.inner_text("#feed")
    assert page.is_disabled("#kill")
    serve(held.pop())

    page.wait_for_selector("#notice")
    assert page.is_disabled("#kill")
    snap(page, "preview", 390)
    send("seed")
    state = "live"
    page.reload()
    page.wait_for_selector("#queue article")
    page.wait_for_function(
        "()=>document.querySelector('#feed').innerText.includes('SSE update')"
    )
    page.wait_for_function(
        "()=>document.querySelector('#pendingCount').textContent==='4'"
    )
    page.wait_for_selector("#chain.good")
    snap(page, "studio", 1440)
    snap(page, "studio", 390, True)
    page.focus("#search")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.matches('#category:focus-visible')")
    page.fill("#search", "no-such-event")
    page.wait_for_selector("#feed .empty")
    page.fill("#search", "")
    for name in ["receipt", "learn"]:
        page.click("#" + name)
        page.wait_for_selector("dialog a[download]")
        with page.expect_download() as download:
            page.click("dialog a[download]")
        assert download.value.path().stat().st_size > 0
        page.keyboard.press("Escape")
    for name in ["sessions", "vault", "pins", "approvals", "policy"]:
        page.click('nav a[href="#' + name + '"]')
        check(page)
        if name in ("vault", "pins"):
            page.click("#" + name + " summary")
            check(page)
        if name == "approvals":
            for label in ["Allow once", "Allow session", "Deny"]:
                page.locator("#requests article").first.get_by_text(
                    label, exact=True
                ).click()
                page.wait_for_timeout(120)
            assert page.locator("#requests article").count() == 1
    page.wait_for_selector("#evaluation strong")
    page.fill("#url", "https://api.github.com/")
    page.select_option("#method", "POST")
    page.uncheck("#creds")
    page.wait_for_selector("#evaluation .good")
    policy = page.input_value("#toml")
    page.fill(
        "#toml", policy.replace("deny_hosts = [", 'deny_hosts = ["api.github.com", ')
    )
    page.click("#save")
    page.wait_for_selector("#feedback.good")
    page.wait_for_selector("#evaluation .bad")
    page.click('nav a[href="#overview"]')
    for op in ["kill", "rollback"]:
        page.click("#" + op)
        page.click("dialog .danger")
        page.wait_for_selector("dialog", state="hidden")
        page.wait_for_function("op=>document.getElementById(op).disabled", arg=op)
    assert not errors, errors
    print(
        "Studio preview, real handler responses, SSE, approval decisions, policy, downloads and session actions passed. No normal-flow console errors.",
        flush=True,
    )
    page.click('nav a[href="#policy"]')
    page.fill("#toml", "malformed policy")
    page.click("#save")
    page.wait_for_selector("#feedback.bad")
    state = "partial"
    page.click("#refresh")
    page.wait_for_selector("#errors")
    assert "Access denied" in page.inner_text("#errors")
    assert page.input_value("#toml") == "malformed policy"
    assert page.locator("#secrets details").count() == 1
    assert all("400" in e or "403" in e for e in errors), errors
    print(
        "Expected HTTP 400 and 403 states retained the draft and other panels.",
        flush=True,
    )
    b.close()


try:
    with sync_playwright() as p:
        run(p)
finally:
    print('{"url":"end"}', file=transport.stdin, flush=True)
    transport.stdin.close()
    transport.wait(timeout=5)
