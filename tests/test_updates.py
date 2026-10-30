from __future__ import annotations

from dataclasses import replace

import httpx
import pytest
from network import serve

from sitrails.app import create_app
from sitrails.updater import RELEASES_URL, UpdateError, check_for_updates


@pytest.fixture
def github(monkeypatch):
    state = {"tag": "v0.3.4", "fail": False, "requests": [], "clients": []}
    monkeypatch.setattr("sitrails.updater.__version__", "0.3.3")
    real_client = httpx.Client

    def handle(request):
        state["requests"].append(request)
        assert str(request.url) == RELEASES_URL
        assert "authorization" not in request.headers
        if state["fail"]:
            raise httpx.ConnectError("synthetic-private-network-error")
        return httpx.Response(200, json={"tag_name": state["tag"]})

    def client(**kwargs):
        state["clients"].append(kwargs)
        return real_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr("sitrails.updater.httpx.Client", client)
    monkeypatch.setattr(
        "sitrails.updater.install_release",
        lambda _: pytest.fail("Checking for updates must not install a release"),
    )
    return state


@pytest.mark.parametrize(
    "running,latest,status",
    [
        ("0.3.3", "v0.3.4", "update_available"),
        ("0.3.3", "v0.3.3", "up_to_date"),
        ("0.3.3", "v0.3.2", "ahead"),
    ],
)
def test_update_check_compares_versions_without_installing(
    github, monkeypatch, running, latest, status
):
    monkeypatch.setattr("sitrails.updater.__version__", running)
    github["tag"] = latest
    assert check_for_updates() == {
        "current_version": running,
        "latest_version": latest[1:],
        "status": status,
        "release_url": f"https://github.com/appatalks/sitrails/releases/tag/{latest}",
        "update_command": "sitrails update",
    }
    assert github["clients"] == [
        {"timeout": 10, "trust_env": False, "follow_redirects": False}
    ]
    assert github["requests"][0].headers["user-agent"] == f"sitrails/{running}"


def test_update_check_reports_network_and_bad_tag_failures(github):
    github["fail"] = True
    with pytest.raises(UpdateError, match="could not check GitHub"):
        check_for_updates()
    github["fail"] = False
    github["tag"] = "v0.3.4-preview"
    with pytest.raises(UpdateError, match="unsupported release version"):
        check_for_updates()


async def test_updates_api_is_explicit_local_only_and_surfaces_errors(client, github):
    http, _ = client
    assert (await http.get("/api/settings")).is_success
    assert (await http.get("/api/status")).is_success
    assert github["requests"] == []
    assert (await http.get("/api/updates/check")).status_code == 405
    assert (
        await http.post(
            "/api/updates/check", headers={"origin": "https://evil.example"}
        )
    ).status_code == 403
    assert github["requests"] == []
    assert (await http.post("/api/updates/check")).json()["status"] == "update_available"
    github["fail"] = True
    response = await http.post("/api/updates/check")
    assert response.status_code == 502
    assert "could not check GitHub" in response.json()["detail"]
    assert "synthetic-private-network-error" not in response.text


def test_settings_update_check_button_is_manual_and_retryable(settings, request, github):
    if not request.config.getoption("--browser-tests"):
        pytest.skip("Use --browser-tests after installing Chromium")
    from playwright.sync_api import expect, sync_playwright

    with serve(lambda port: create_app(replace(settings, port=port))) as (_, base):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                page = browser.new_page(viewport={"width": 1540, "height": 1000})
                page.goto(base)
                page.locator("#nav-settings").click()
                expect(page.locator("#settings-section")).to_be_visible()
                assert github["requests"] == []
                page.get_by_role("tab", name="Updates", exact=True).click()
                button = page.get_by_role("button", name="Check for updates", exact=True)
                result = page.locator("#settings-update-result")
                button.click()
                expect(result).to_contain_text("Sitrails 0.3.4 is available")
                expect(result).to_contain_text("sitrails update")
                expect(result.get_by_role("link")).to_have_attribute(
                    "href", "https://github.com/appatalks/sitrails/releases/tag/v0.3.4"
                )
                expect(page.locator("#settings-section")).to_be_visible()
                github["tag"] = "v0.3.3"
                button.click()
                expect(result).to_contain_text("Sitrails 0.3.3 is up to date")
                github["fail"] = True
                button.click()
                expect(result).to_contain_text("Update check failed")
                expect(result).not_to_contain_text("synthetic-private-network-error")
                expect(button).to_be_enabled()
                github["fail"] = False
                github["tag"] = "v0.3.2"
                button.click()
                expect(result).to_contain_text("newer than the latest stable release")
                page.locator("#settings-close").click()
                page.set_viewport_size({"width": 390, "height": 844})
                page.locator("#settings-open").click()
                page.get_by_role("tab", name="Updates", exact=True).click()
                expect(button).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
            finally:
                browser.close()
