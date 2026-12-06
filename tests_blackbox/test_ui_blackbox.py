"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import json
import unittest

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, req


class UiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests covering REQ-013 and REQ-014."""

    @req("REQ-013")
    def test_webui_login_subpath_role_tabs_and_identity_pill(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        daughter = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ui-daughter"},
            expected_status=(200, 201),
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                page.evaluate(
                    """(() => {
                        document.getElementById('login-api-key').value = 'bad';
                        document.getElementById('login-signing-secret').value = 'bad';
                        document.getElementById('login-form').requestSubmit();
                    })()"""
                )
                page.wait_for("!document.getElementById('login-error').classList.contains('hidden')")
                page.console_errors.clear()

                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-api-key').value = {json.dumps(daughter['api_key'])};
                        document.getElementById('login-signing-secret').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('login-api-base').value = '';
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('dashboard').classList.contains('hidden')")

                state = page.evaluate(
                    """(() => {
                        const badge = document.getElementById('current-key-tier');
                        const dot = badge ? badge.querySelector('.identity-pill-dot') : null;
                        const nameEl = badge ? badge.querySelector('.identity-pill-name') : null;
                        const keysBtn = document.getElementById('keys-tab-btn');
                        const settingsBtn = document.getElementById('settings-tab-btn');
                        const auditBtn = document.getElementById('audit-tab-btn');
                        return {
                            hasPill: !!badge && badge.classList.contains('identity-pill'),
                            hasDaughterClass: !!badge && badge.classList.contains('identity-pill-daughter'),
                            hasDot: !!dot,
                            nameText: nameEl ? nameEl.textContent : '',
                            pillText: badge ? badge.textContent : '',
                            keysHidden: !keysBtn || keysBtn.classList.contains('hidden') || getComputedStyle(keysBtn).display === 'none',
                            settingsHidden: !settingsBtn || settingsBtn.classList.contains('hidden') || getComputedStyle(settingsBtn).display === 'none',
                            auditHidden: !auditBtn || auditBtn.classList.contains('hidden') || getComputedStyle(auditBtn).display === 'none',
                        };
                    })()"""
                )
                self.assertTrue(state["hasPill"], state)
                self.assertTrue(state["hasDaughterClass"], state)
                self.assertTrue(state["hasDot"], state)
                self.assertEqual(state["nameText"], "bb-ui-daughter")
                self.assertIn("DAUGHTER", state["pillText"])
                self.assertTrue(state["keysHidden"], state)
                self.assertTrue(state["settingsHidden"], state)
                self.assertTrue(state["auditHidden"], state)
                self.assertEqual(page.page_errors, [])
                unexpected_console = [e for e in page.console_errors if "401" not in e]
                self.assertEqual(unexpected_console, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter['id']}", expected_status=(200, 204))

    @req("REQ-014")
    def test_webui_breeze_surfaces_fadein_and_responsive_viewports(self) -> None:
        daemon = CTX["daemon"]
        with HeadlessChromium() as page:
            page.set_viewport(1440, 900)
            page.goto(daemon.base_url + "/")

            css_check = page.evaluate(
                """(() => {
                    const card = document.querySelector('.login-card');
                    const cardStyle = card ? getComputedStyle(card) : null;
                    let fadeHasTransform = false;
                    for (const sheet of document.styleSheets) {
                        for (const rule of sheet.cssRules || []) {
                            if (rule.type === CSSRule.KEYFRAMES_RULE && rule.name === 'fadeIn') {
                                for (const kf of rule.cssRules) {
                                    if (kf.style.transform && kf.style.transform !== 'none') {
                                        fadeHasTransform = true;
                                    }
                                }
                            }
                        }
                    }
                    return {
                        loginBg: cardStyle ? cardStyle.backgroundColor : '',
                        loginBorder: cardStyle ? cardStyle.borderTopColor : '',
                        fadeHasTransform,
                    };
                })()"""
            )
            self.assertEqual(css_check["loginBg"], "rgb(56, 62, 69)")
            self.assertEqual(css_check["loginBorder"], "rgb(86, 91, 99)")
            self.assertFalse(css_check["fadeHasTransform"])

            page.evaluate(
                f"""(() => {{
                    document.getElementById('login-api-key').value = {json.dumps(daemon.master_key)};
                    document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                    document.getElementById('login-form').requestSubmit();
                }})()"""
            )
            page.wait_for(
                "!document.getElementById('dashboard').classList.contains('hidden') "
                "&& !document.getElementById('keys-tab-btn').classList.contains('hidden')"
            )

            desktop = page.evaluate(
                """(() => {
                    document.getElementById('open-create-endpoint')?.click();
                    const badge = document.getElementById('current-key-tier');
                    const modal = document.querySelector('#create-endpoint-modal .modal-card');
                    const keysBtn = document.getElementById('keys-tab-btn');
                    const settingsBtn = document.getElementById('settings-tab-btn');
                    const auditBtn = document.getElementById('audit-tab-btn');
                    const dash = document.getElementById('dashboard');
                    return {
                        masterPill: !!badge && badge.classList.contains('identity-pill-master'),
                        keysVisible: !!keysBtn && !keysBtn.classList.contains('hidden'),
                        settingsVisible: !!settingsBtn && !settingsBtn.classList.contains('hidden'),
                        auditVisible: !!auditBtn && !auditBtn.classList.contains('hidden'),
                        modalBg: modal ? getComputedStyle(modal).backgroundColor : '',
                        modalBorder: modal ? getComputedStyle(modal).borderTopColor : '',
                        dashWidth: dash ? dash.getBoundingClientRect().width : 0,
                        scrollW: document.documentElement.scrollWidth,
                        innerW: window.innerWidth,
                    };
                })()"""
            )
            self.assertTrue(desktop["masterPill"], desktop)
            self.assertTrue(desktop["keysVisible"], desktop)
            self.assertTrue(desktop["settingsVisible"], desktop)
            self.assertTrue(desktop["auditVisible"], desktop)
            self.assertEqual(desktop["modalBg"], "rgb(56, 62, 69)")
            self.assertEqual(desktop["modalBorder"], "rgb(86, 91, 99)")
            self.assertGreater(desktop["dashWidth"], 1200)
            self.assertLessEqual(desktop["scrollW"], desktop["innerW"])

            page.set_viewport(390, 844)
            mobile = page.evaluate(
                """(() => ({
                    scrollW: document.documentElement.scrollWidth,
                    innerW: window.innerWidth,
                }))()"""
            )
            self.assertLessEqual(mobile["scrollW"], mobile["innerW"])
            self.assertEqual(page.page_errors, [])
            unexpected_console = [e for e in page.console_errors if "401" not in e]
            self.assertEqual(unexpected_console, [])
