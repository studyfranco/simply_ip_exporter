"""Strictly black-box browser UI acceptance tests using headless Chromium CDP."""

from __future__ import annotations

import json
import time
import unittest

from cdp_helper import HeadlessChromium
from run_blackbox import CTX, CanonicalClient, req

_LAST_BROWSER_MASTER_TS = 0


def _wait_fresh_browser_master_second() -> None:
    """Ensure consecutive browser Master sessions do not share a Unix second in ReplayGuard."""
    while int(time.time()) <= _LAST_BROWSER_MASTER_TS:
        time.sleep(0.1)


def _mark_browser_master_done() -> None:
    """Record the latest Unix second used by a browser Master session."""
    global _LAST_BROWSER_MASTER_TS
    _LAST_BROWSER_MASTER_TS = max(_LAST_BROWSER_MASTER_TS, int(time.time()))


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

                has_api_base = page.evaluate("!!document.getElementById('login-api-base')")
                self.assertTrue(has_api_base, "Missing #login-api-base subpath override input")
                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-api-key').value = {json.dumps(daughter['api_key'])};
                        document.getElementById('login-signing-secret').value = {json.dumps(daughter['signing_secret'])};
                        document.getElementById('login-api-base').value = '/subpath-mismatch';
                        document.getElementById('login-error').classList.add('hidden');
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for("!document.getElementById('login-error').classList.contains('hidden')")
                self.assertTrue(
                    page.evaluate("document.getElementById('dashboard').classList.contains('hidden')")
                )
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
                self.assertEqual(page.console_errors, [])
        finally:
            master.json("DELETE", f"/api/keys/{daughter['id']}", expected_status=(200, 204))

    @req("REQ-014")
    def test_webui_breeze_surfaces_fadein_and_responsive_viewports(self) -> None:
        daemon = CTX["daemon"]
        try:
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

                _wait_fresh_browser_master_second()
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
                        const openBtn = document.getElementById('open-create-endpoint');
                        if (!openBtn) {
                            throw new Error('Missing #open-create-endpoint button');
                        }
                        openBtn.click();
                        const modalOverlay = document.getElementById('create-endpoint-modal');
                        const badge = document.getElementById('current-key-tier');
                        const modal = document.querySelector('#create-endpoint-modal .modal-card');
                        const keysBtn = document.getElementById('keys-tab-btn');
                        const settingsBtn = document.getElementById('settings-tab-btn');
                        const auditBtn = document.getElementById('audit-tab-btn');
                        const dash = document.getElementById('dashboard');
                        return {
                            modalOpened: !!modalOverlay && !modalOverlay.classList.contains('hidden'),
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
                self.assertTrue(desktop["modalOpened"], desktop)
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
                self.assertEqual(page.console_errors, [])
        finally:
            _mark_browser_master_done()

    @req("REQ-013")
    def test_webui_attribute_xss_escaping(self) -> None:
        daemon = CTX["daemon"]
        vault = CTX["vault"]
        master: CanonicalClient = daemon.client()

        xss_group_id = "33333333-3333-4333-8333-333333333333"
        xss_group_name = 'grp & < > " \' data-pwn="grp\' onmouseover="window.__xss=1'
        xss_key_name = 'key & < > " \' data-pwn="key\' onmouseover="window.__xss=1'
        xss_ep_name = 'ep & < > " \' data-pwn="ep\' autofocus onfocus="window.__xss=1'
        xss_ep_desc = 'desc & < > " \' data-pwn="desc\' onmouseover="window.__xss=1'

        vault.extra_groups = [{"id": xss_group_id, "name": xss_group_name}]
        key_rec = master.json(
            "POST", "/api/keys", {"name": xss_key_name}, expected_status=(200, 201)
        )
        ep_xss = master.json(
            "POST",
            "/api/endpoints",
            {
                "name": xss_ep_name,
                "description": xss_ep_desc,
                "vault_groups": "Main_Ban",
                "ttl_seconds": 300,
            },
            expected_status=(200, 201),
        )

        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                _wait_fresh_browser_master_second()
                page.evaluate(
                    f"""(() => {{
                        window.__xss = 0;
                        document.getElementById('login-api-key').value = {json.dumps(daemon.master_key)};
                        document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for(
                    "!document.getElementById('dashboard').classList.contains('hidden') "
                    "&& document.querySelectorAll('#endpoints-body tr').length >= 1"
                )

                endpoints_pwn = page.evaluate("document.querySelectorAll('#endpoints-body [data-pwn]').length")
                self.assertEqual(endpoints_pwn, 0, "Attribute injection detected inside #endpoints-body")
                self.assertIn(
                    xss_ep_name,
                    page.evaluate("document.getElementById('endpoints-body').textContent"),
                )

                page.evaluate("document.getElementById('open-create-endpoint').click()")
                page.wait_for("!document.getElementById('create-endpoint-modal').classList.contains('hidden')")
                ep_modal_pwn = page.evaluate("document.querySelectorAll('[data-pwn]').length")
                self.assertEqual(ep_modal_pwn, 0, "Attribute injection detected inside create-endpoint modal")
                self.assertIn(
                    xss_group_name,
                    page.evaluate("document.getElementById('create-endpoint-modal').textContent"),
                )

                page.evaluate(
                    """(() => {
                        document.getElementById('create-endpoint-modal').classList.add('hidden');
                        document.getElementById('keys-tab-btn').click();
                    })()"""
                )
                page.wait_for(
                    "!document.getElementById('tab-keys').classList.contains('hidden') "
                    "&& document.querySelectorAll('#keys-body tr').length >= 1"
                )
                keys_pwn = page.evaluate("document.querySelectorAll('[data-pwn]').length")
                self.assertEqual(keys_pwn, 0, "Attribute injection detected inside Keys tab")
                self.assertIn(
                    xss_key_name,
                    page.evaluate("document.getElementById('keys-body').textContent"),
                )

                page.evaluate("document.getElementById('audit-tab-btn').click()")
                page.wait_for(
                    "!document.getElementById('tab-audit').classList.contains('hidden') "
                    "&& document.querySelectorAll('#audit-body tr').length >= 1"
                )
                audit_pwn = page.evaluate("document.querySelectorAll('[data-pwn]').length")
                self.assertEqual(audit_pwn, 0, "Attribute injection detected inside Audit tab")

                self.assertEqual(page.evaluate("window.__xss"), 0)
                self.assertEqual(page.page_errors, [])
                self.assertEqual(page.console_errors, [])
        finally:
            _mark_browser_master_done()
            vault.extra_groups = []
            master.request("DELETE", f"/api/endpoints/{ep_xss['id']}")
            master.request("DELETE", f"/api/keys/{key_rec['id']}")

    @req("REQ-013")
    def test_webui_endpoint_delete_failure_shows_error_toast(self) -> None:
        daemon = CTX["daemon"]
        master: CanonicalClient = daemon.client()
        ep_del = master.json(
            "POST",
            "/api/endpoints",
            {
                "name": "bb-ui-delete-fail",
                "vault_groups": "Main_Ban",
                "ttl_seconds": 300,
            },
            expected_status=(200, 201),
        )
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                _wait_fresh_browser_master_second()
                page.evaluate(
                    f"""(() => {{
                        window.__unhandledRejections = [];
                        window.addEventListener('unhandledrejection', (ev) => {{
                            window.__unhandledRejections.push(String(ev.reason));
                        }});
                        document.getElementById('login-api-key').value = {json.dumps(daemon.master_key)};
                        document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for(
                    "!document.getElementById('dashboard').classList.contains('hidden') "
                    "&& document.querySelectorAll('#endpoints-body [data-delete-endpoint]').length >= 1"
                )

                # Delete ep_del server-side so browser DELETE /api/endpoints/{id} gets real HTTP 404
                master.json("DELETE", f"/api/endpoints/{ep_del['id']}", expected_status=(200, 204))

                page.console_errors.clear()
                clicked = page.evaluate(
                    f"""(() => {{
                        window.confirm = () => true;
                        const targetId = {json.dumps(ep_del['id'])};
                        const btn = Array.from(document.querySelectorAll('#endpoints-body [data-delete-endpoint]'))
                            .find((el) => el.getAttribute('data-delete-endpoint') === targetId);
                        if (!btn) return false;
                        btn.click();
                        return true;
                    }})()"""
                )
                self.assertTrue(clicked, "Could not locate [data-delete-endpoint] button for bb-ui-delete-fail")
                page.wait_for(
                    "document.querySelectorAll('#toast-container .toast.toast-error').length > 0",
                    timeout=10.0,
                    desc="visible error toast on failed endpoint delete",
                )
                toast_txt = page.evaluate(
                    "document.querySelector('#toast-container .toast.toast-error').textContent.trim()"
                )
                self.assertTrue(len(toast_txt) > 0)
                self.assertEqual(page.evaluate("window.__unhandledRejections"), [])
                self.assertEqual(page.page_errors, [])
                self.assertFalse(
                    any("401" in e for e in page.console_errors),
                    f"Unexpected 401 replay/auth failure on delete: {page.console_errors}",
                )
                unexpected_console = [e for e in page.console_errors if "404" not in e]
                self.assertEqual(unexpected_console, [])
        finally:
            _mark_browser_master_done()
            master.request("DELETE", f"/api/endpoints/{ep_del['id']}")

    @req("REQ-012", "REQ-014")
    def test_webui_audit_datalist_and_filter_aria_labels(self) -> None:
        daemon = CTX["daemon"]
        try:
            with HeadlessChromium() as page:
                page.set_viewport(1440, 900)
                page.goto(daemon.base_url + "/")

                _wait_fresh_browser_master_second()
                page.evaluate(
                    f"""(() => {{
                        document.getElementById('login-api-key').value = {json.dumps(daemon.master_key)};
                        document.getElementById('login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.getElementById('login-form').requestSubmit();
                    }})()"""
                )
                page.wait_for(
                    "!document.getElementById('dashboard').classList.contains('hidden') "
                    "&& !document.getElementById('audit-tab-btn').classList.contains('hidden')"
                )

                page.evaluate("document.getElementById('audit-tab-btn').click()")
                page.wait_for("!document.getElementById('tab-audit').classList.contains('hidden')")

                audit_ui = page.evaluate(
                    """(() => {
                        const options = Array.from(
                            document.querySelectorAll('#audit-action-options option')
                        ).map(o => o.value);
                        const filters = ['audit-action-filter', 'audit-ip-filter', 'audit-key-filter'].map(id => {
                            const node = document.getElementById(id);
                            return {
                                id,
                                exists: !!node,
                                ariaLabel: node ? (node.getAttribute('aria-label') || '').trim() : '',
                            };
                        });
                        const dateFilters = ['audit-since-filter', 'audit-until-filter'].map(id => ({
                            id,
                            exists: !!document.getElementById(id),
                        }));
                        const unlabeledControls = [];
                        for (const ctrl of document.querySelectorAll('#tab-audit input, #tab-audit select, #tab-audit button')) {
                            const st = getComputedStyle(ctrl);
                            if (st.display === 'none' || st.visibility === 'hidden') continue;
                            const aria = (ctrl.getAttribute('aria-label') || '').trim();
                            const title = (ctrl.getAttribute('title') || '').trim();
                            const text = (ctrl.textContent || '').trim();
                            const id = ctrl.getAttribute('id');
                            const hasFor = id ? !!document.querySelector(`label[for="${id}"]`) : false;
                            const wrappedLabel = !!ctrl.closest('label');
                            if (!aria && !title && !text && !hasFor && !wrappedLabel) {
                                unlabeledControls.push(id || ctrl.tagName);
                            }
                        }
                        return {
                            options,
                            filters,
                            dateFilters,
                            unlabeledControls,
                            scrollW: document.documentElement.scrollWidth,
                            innerW: window.innerWidth,
                        };
                    })()"""
                )
                self.assertIn("KEY_GROUP_GRANT", audit_ui["options"], audit_ui["options"])
                self.assertIn("KEY_GROUP_REVOKE", audit_ui["options"], audit_ui["options"])
                self.assertNotIn("VAULT_GROUP_GRANT", audit_ui["options"], audit_ui["options"])
                self.assertNotIn("VAULT_GROUP_REVOKE", audit_ui["options"], audit_ui["options"])

                for f in audit_ui["filters"]:
                    self.assertTrue(f["exists"], f"Missing filter input #{f['id']}")
                    self.assertTrue(
                        len(f["ariaLabel"]) > 0,
                        f"Filter input #{f['id']} must have a non-empty aria-label",
                    )
                for df in audit_ui["dateFilters"]:
                    self.assertTrue(df["exists"], f"Missing date filter input #{df['id']}")
                self.assertEqual(audit_ui["unlabeledControls"], [])
                self.assertLessEqual(audit_ui["scrollW"], audit_ui["innerW"])

                page.set_viewport(390, 844)
                mobile = page.evaluate(
                    "({ scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth })"
                )
                self.assertLessEqual(mobile["scrollW"], mobile["innerW"])
                self.assertEqual(page.page_errors, [])
                self.assertEqual(page.console_errors, [])
        finally:
            _mark_browser_master_done()
