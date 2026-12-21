"""Strictly black-box HTTP API acceptance tests derived from docs/specs/FEATURES.md."""

from __future__ import annotations

import datetime
import json
import time
import unittest
import urllib.error
import urllib.request
from typing import Any

from run_blackbox import CTX, CanonicalClient, MockVaultServer, req


def _http_call(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    req_obj = urllib.request.Request(url, headers=headers or {}, method=method.upper())
    try:
        with urllib.request.urlopen(req_obj, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class ApiBlackboxTests(unittest.TestCase):
    """Black-box acceptance tests covering REQ-001 through REQ-012."""

    @req("REQ-001")
    def test_health_and_readiness_probes(self) -> None:
        base = CTX["daemon"].base_url
        for path in ("/health", "/healthz"):
            s, _, b = _http_call("GET", f"{base}{path}")
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ok")
            self.assertEqual(body.get("service"), "simply_ip_exporter")
        for path in ("/ready", "/readyz"):
            s, _, b = _http_call("GET", f"{base}{path}")
            self.assertEqual(s, 200)
            body = json.loads(b.decode("utf-8"))
            self.assertEqual(body.get("status"), "ready")

    @req("REQ-002")
    def test_canonical_auth_replay_bound_ips_and_strict_json(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        self.assertEqual(master.request("GET", "/api/auth/me", signed=False)[0], 401)

        stale_ts = str(int(time.time()) - 400)
        self.assertEqual(master.request("GET", "/api/auth/me", timestamp=stale_ts)[0], 401)

        hdrs = master.sign_headers("GET", "/api/auth/me", b"")
        self.assertEqual(
            master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)[0], 200
        )
        self.assertEqual(
            master.request("GET", "/api/auth/me", signed=False, extra_headers=hdrs)[0], 401
        )

        s_bad, _, _ = master.request(
            "POST", "/api/keys", json_body={"name": "bad", "extra_unknown": 1}
        )
        self.assertIn(s_bad, (400, 422))

        k = master.json(
            "POST",
            "/api/keys",
            {"name": "bb-ip-bound", "bound_ips": "127.0.0.1/32"},
            expected_status=(200, 201),
        )
        try:
            kc = CanonicalClient(master.base_url, k["api_key"], k["signing_secret"])
            self.assertEqual(kc.request("GET", "/api/auth/me")[0], 200)
            self.assertEqual(
                kc.request(
                    "GET", "/api/auth/me", extra_headers={"X-Forwarded-For": "198.51.100.10"}
                )[0],
                403,
            )
        finally:
            master.json("DELETE", f"/api/keys/{k['id']}", expected_status=(200, 204))

    @req("REQ-003", "REQ-004", "REQ-005", "REQ-006", "REQ-011", "REQ-012")
    def test_master_immutability_rbac_groups_keys_endpoints_settings_and_audit(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        keys = master.json("GET", "/api/keys", expected_status=200)
        master_row = next(k for k in keys if k["is_master"])

        # Master cannot be renamed, rotated, or deleted; is_master rejected on create
        for method, path, body in (
            ("PUT", f"/api/keys/{master_row['id']}", {"name": "renamed-master"}),
            ("POST", f"/api/keys/{master_row['id']}/rotate", {}),
            ("POST", f"/api/keys/{master_row['id']}/rotate-secret", {}),
            ("DELETE", f"/api/keys/{master_row['id']}", None),
        ):
            self.assertEqual(master.request(method, path, json_body=body)[0], 403)
        self.assertIn(
            master.request("POST", "/api/keys", json_body={"name": "m", "is_master": True})[0],
            (400, 422),
        )

        # Master settings & audit introspection + Daughter 403 check
        settings = master.json("GET", "/api/settings", expected_status=200)
        self.assertIn("vault_base_url", settings)
        self.assertTrue(settings.get("encryption_enabled"))
        self.assertNotIn("EXPORTER_ENCRYPTION_KEY", json.dumps(settings))
        self.assertNotIn("signing_secret", settings)

        vgroups = master.json("GET", "/api/vault-groups", expected_status=200)
        main_gid = next(g["id"] for g in vgroups if g["name"] == "Main_Ban")

        d_a = master.json(
            "POST", "/api/keys", {"name": "bb-daughter-a"}, expected_status=(200, 201)
        )
        d_b = master.json(
            "POST", "/api/keys", {"name": "bb-daughter-b"}, expected_status=(200, 201)
        )
        ca = CanonicalClient(master.base_url, d_a["api_key"], d_a["signing_secret"])
        cb = CanonicalClient(master.base_url, d_b["api_key"], d_b["signing_secret"])

        ep_id = None
        try:
            self.assertEqual(ca.request("GET", "/api/keys")[0], 403)
            self.assertEqual(ca.request("GET", "/api/settings")[0], 403)
            self.assertEqual(ca.request("GET", "/api/audit-logs")[0], 403)

            # Update Daughter A via PUT /api/keys/{id}
            upd_a = master.json(
                "PUT",
                f"/api/keys/{d_a['id']}",
                {"name": "bb-daughter-a-renamed"},
                expected_status=200,
            )
            self.assertEqual(upd_a["name"], "bb-daughter-a-renamed")

            # Vault group permissions scoping (REQ-005)
            grant = master.json(
                "POST",
                f"/api/keys/{d_a['id']}/groups",
                {"vault_group_id": main_gid},
                expected_status=(200, 201),
            )
            self.assertEqual(ca.request("GET", "/api/vault-groups")[0], 403)
            self.assertTrue(
                any(
                    g["vault_group_name"] == "Main_Ban"
                    for g in ca.json(
                        "GET", f"/api/keys/{d_a['id']}/groups", expected_status=200
                    )
                )
            )
            self.assertEqual(
                ca.request(
                    "POST",
                    "/api/endpoints",
                    json_body={"name": "ungranted", "vault_groups": "Extra_Ban"},
                )[0],
                403,
            )

            # Endpoint CRUD + ownership isolation (non-oracle 404) + Master reassignment (REQ-006)
            ep = ca.json(
                "POST",
                "/api/endpoints",
                {"name": "bb-ep-a", "vault_groups": "Main_Ban", "ttl_seconds": 300},
                expected_status=(200, 201),
            )
            ep_id = ep["id"]
            self.assertTrue(ep["token_secret"])
            self.assertIn("/feed/v1/", ep["feed_path"])
            missing_uuid = "00000000-0000-4000-8000-000000000099"
            s_put_owned, _, b_put_owned = cb.request(
                "PUT", f"/api/endpoints/{ep_id}", json_body={"name": "hijack"}
            )
            s_put_missing, _, b_put_missing = cb.request(
                "PUT", f"/api/endpoints/{missing_uuid}", json_body={"name": "hijack"}
            )
            self.assertEqual(s_put_owned, 404)
            self.assertEqual(s_put_missing, 404)
            self.assertEqual(json.loads(b_put_owned.decode("utf-8")), json.loads(b_put_missing.decode("utf-8")))

            s_del_owned, _, b_del_owned = cb.request("DELETE", f"/api/endpoints/{ep_id}")
            s_del_missing, _, b_del_missing = cb.request("DELETE", f"/api/endpoints/{missing_uuid}")
            self.assertEqual(s_del_owned, 404)
            self.assertEqual(s_del_missing, 404)
            self.assertEqual(json.loads(b_del_owned.decode("utf-8")), json.loads(b_del_missing.decode("utf-8")))

            # Conflict 409 when deleting Daughter A while owning endpoint without ?reassign_to=
            s_conf, _, b_conf = master.request("DELETE", f"/api/keys/{d_a['id']}")
            self.assertEqual(s_conf, 409)
            self.assertIn("bb-ep-a", b_conf.decode("utf-8", "replace"))

            # Rotate credentials on Daughter B & verify old credentials immediately 401
            rot = master.json("POST", f"/api/keys/{d_b['id']}/rotate", expected_status=200)
            self.assertEqual(
                CanonicalClient(master.base_url, d_b["api_key"], d_b["signing_secret"]).request(
                    "GET", "/api/auth/me"
                )[0],
                401,
            )
            rot_sec = master.json(
                "POST", f"/api/keys/{d_b['id']}/rotate-secret", expected_status=200
            )
            self.assertEqual(
                CanonicalClient(
                    master.base_url, rot["api_key"], rot_sec["signing_secret"]
                ).request("GET", "/api/auth/me")[0],
                200,
            )

            # Reassign endpoint to Master via PUT /api/endpoints/{id}/owner, update with explicit client_ip,
            # revoke grant, delete Daughter A and endpoint, then verify REQ-012 audit filters
            reassigned = master.json(
                "PUT",
                f"/api/endpoints/{ep_id}/owner",
                {"owner_key_id": master_row["id"]},
                expected_status=200,
            )
            self.assertEqual(reassigned["owner_key_id"], master_row["id"])
            s_audit_upd, _, _ = master.request(
                "PUT",
                f"/api/endpoints/{ep_id}",
                json_body={"description": "bb-audit-ip-marker"},
                extra_headers={"X-Forwarded-For": "198.51.100.220"},
            )
            self.assertEqual(s_audit_upd, 200)
            master.json(
                "DELETE",
                f"/api/keys/{d_a['id']}/groups/{grant['id']}",
                expected_status=(200, 204),
            )
            master.json("DELETE", f"/api/keys/{d_a['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/endpoints/{ep_id}", expected_status=(200, 204))
            ep_id = None

            logs = master.json("GET", "/api/audit-logs?limit=25", expected_status=200)
            self.assertGreaterEqual(len(logs), 3)
            page0 = master.json("GET", "/api/audit-logs?limit=1&offset=0", expected_status=200)
            page1 = master.json("GET", "/api/audit-logs?limit=1&offset=1", expected_status=200)
            self.assertEqual(len(page0), 1)
            self.assertEqual(len(page1), 1)
            self.assertEqual(page0[0]["id"], logs[0]["id"])
            self.assertEqual(page1[0]["id"], logs[1]["id"])
            self.assertNotEqual(page0[0]["id"], page1[0]["id"])

            grant_logs = master.json(
                "GET", "/api/audit-logs?action=KEY_GROUP_GRANT&limit=10", expected_status=200
            )
            self.assertGreaterEqual(len(grant_logs), 1)
            self.assertTrue(all(row["action"] == "KEY_GROUP_GRANT" for row in grant_logs))
            revoke_logs = master.json(
                "GET", "/api/audit-logs?action=KEY_GROUP_REVOKE&limit=10", expected_status=200
            )
            self.assertGreaterEqual(len(revoke_logs), 1)
            self.assertTrue(all(row["action"] == "KEY_GROUP_REVOKE" for row in revoke_logs))

            ip_logs = master.json(
                "GET",
                f"/api/audit-logs?action=ENDPOINT_UPDATE&api_key={master_row['id']}&client_ip=198.51.100.220&limit=10",
                expected_status=200,
            )
            self.assertGreaterEqual(len(ip_logs), 1)
            self.assertTrue(
                all(
                    row["action"] == "ENDPOINT_UPDATE"
                    and row["api_key_id"] == master_row["id"]
                    and row["client_ip"] == "198.51.100.220"
                    for row in ip_logs
                )
            )
            self.assertEqual(
                master.json(
                    "GET",
                    "/api/audit-logs?client_ip=198.51.100.254&limit=10",
                    expected_status=200,
                ),
                [],
            )

            latest_raw_ts = logs[0]["timestamp"]
            latest_rfc3339 = (
                latest_raw_ts if latest_raw_ts.endswith(("Z", "+00:00")) else f"{latest_raw_ts}Z"
            )
            exact_window = master.json(
                "GET",
                f"/api/audit-logs?since={latest_rfc3339}&until={latest_rfc3339}&limit=50",
                expected_status=200,
            )
            self.assertGreaterEqual(len(exact_window), 1)
            self.assertTrue(any(row["id"] == logs[0]["id"] for row in exact_window))

            future_rfc3339 = (
                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.assertEqual(
                master.json(
                    "GET",
                    f"/api/audit-logs?since={future_rfc3339}&limit=10",
                    expected_status=200,
                ),
                [],
            )
            self.assertEqual(
                master.json(
                    "GET",
                    "/api/audit-logs?until=2020-01-01T00:00:00Z&limit=10",
                    expected_status=200,
                ),
                [],
            )
            self.assertEqual(
                master.request("GET", "/api/audit-logs?since=not-an-rfc3339-date")[0],
                400,
            )
            self.assertEqual(
                master.request("GET", "/api/audit-logs?until=not-an-rfc3339-date")[0],
                400,
            )
            self.assertEqual(
                master.request("GET", "/api/audit-logs?unknown_query_param=1")[0],
                400,
            )
        finally:
            if ep_id:
                master.request("DELETE", f"/api/endpoints/{ep_id}")
            master.request("DELETE", f"/api/keys/{d_a['id']}?reassign_to={master_row['id']}")
            master.request("DELETE", f"/api/keys/{d_b['id']}?reassign_to={master_row['id']}")

    @req("REQ-007", "REQ-008", "REQ-009", "REQ-010")
    def test_feed_aggregation_filtering_etag_bound_ips_sync_and_outage(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault: MockVaultServer = CTX["vault"]
        vault.tombstoned = False
        vault.offline = False

        ep = master.json(
            "POST",
            "/api/endpoints",
            {
                "name": "bb-live-feed",
                "vault_groups": "Main_Ban",
                "ttl_seconds": 1,
                "bound_ips": "127.0.0.1/32,203.0.113.0/24",
                "filter_rfc1918": True,
                "filter_bogons": True,
                "filter_loopback": True,
            },
            expected_status=(200, 201),
        )
        feed_url = f"{master.base_url}{ep['feed_path']}"
        try:
            self.assertEqual(
                _http_call("GET", f"{master.base_url}/feed/v1/unknown-token/list.txt")[0], 404
            )

            # Wait up to 20s via admin API for background 15s sync tick to populate in-memory cache
            deadline = time.monotonic() + 20.0
            first_sync_at = None
            while time.monotonic() < deadline:
                eps = master.json("GET", "/api/endpoints", expected_status=200)
                cur = next(item for item in eps if item["id"] == ep["id"])
                if cur.get("last_synced_at"):
                    first_sync_at = cur["last_synced_at"]
                    break
                time.sleep(1.0)
            self.assertIsNotNone(first_sync_at, "endpoint did not sync within 20s")

            # Contiguous CIDR merge (REQ-007) + filtered RFC1918/Bogon/Loopback (REQ-008)
            s_feed, hdrs, raw = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "203.0.113.1"}
            )
            self.assertEqual(s_feed, 200)
            body_txt = raw.decode("utf-8")
            self.assertIn("93.184.216.0/24", body_txt)
            self.assertIn("93.184.217.99", body_txt)
            self.assertNotIn("10.20.30.40", body_txt)
            self.assertNotIn("100.64.0.10", body_txt)
            self.assertNotIn("127.0.0.2", body_txt)

            # Conditional ETag / 304 + endpoint bound_ips rejection (REQ-009)
            etag = hdrs.get("etag")
            self.assertTrue(etag)
            self.assertEqual(
                _http_call(
                    "GET",
                    feed_url,
                    headers={"If-None-Match": etag, "X-Forwarded-For": "203.0.113.2"},
                )[0],
                304,
            )
            self.assertEqual(
                _http_call(
                    "GET", feed_url, headers={"X-Forwarded-For": "198.51.100.77"}
                )[0],
                403,
            )

            # Hot-reload filter_rfc1918=false applies immediately with no restart (REQ-008)
            master.json(
                "PUT",
                f"/api/endpoints/{ep['id']}",
                {"filter_rfc1918": False},
                expected_status=200,
            )
            s_hot, _, raw_hot = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "203.0.113.3"}
            )
            self.assertEqual(s_hot, 200)
            self.assertIn("10.20.30.40", raw_hot.decode("utf-8"))

            # Differential tombstone removal on next sync tick (REQ-010)
            vault.tombstone_at = (
                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5)
            ).strftime("%Y-%m-%dT%H:%M:%S")
            vault.tombstoned = True
            t_deadline = time.monotonic() + 20.0
            diff_done = False
            while time.monotonic() < t_deadline:
                eps = master.json("GET", "/api/endpoints", expected_status=200)
                cur = next(item for item in eps if item["id"] == ep["id"])
                if cur.get("last_synced_at") and cur["last_synced_at"] != first_sync_at:
                    diff_done = True
                    break
                time.sleep(1.0)
            self.assertTrue(diff_done, "differential sync did not advance last_synced_at")

            s_t, _, raw_t = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "203.0.113.4"}
            )
            self.assertEqual(s_t, 200)
            self.assertNotIn("93.184.217.99", raw_t.decode("utf-8"))

            # Vault outage keeps last-known-good feed cached (REQ-010)
            vault.offline = True
            s_out, _, raw_out = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "203.0.113.5"}
            )
            self.assertEqual(s_out, 200)
            self.assertIn("93.184.216.0/24", raw_out.decode("utf-8"))
        finally:
            vault.offline = False
            vault.tombstoned = False
            master.request("DELETE", f"/api/endpoints/{ep['id']}")

    @req("REQ-006", "REQ-010")
    def test_vault_groups_change_evicts_cache_and_resets_sync(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault: MockVaultServer = CTX["vault"]
        vault.tombstoned = False
        vault.offline = False

        ep = master.json(
            "POST",
            "/api/endpoints",
            {
                "name": "bb-group-switch",
                "vault_groups": "Main_Ban",
                "ttl_seconds": 300,
                "filter_rfc1918": True,
                "filter_bogons": False,
                "filter_loopback": True,
            },
            expected_status=(200, 201),
        )
        feed_url = f"{master.base_url}{ep['feed_path']}"
        try:
            deadline = time.monotonic() + 20.0
            synced = False
            while time.monotonic() < deadline:
                eps = master.json("GET", "/api/endpoints", expected_status=200)
                cur = next(item for item in eps if item["id"] == ep["id"])
                if cur.get("last_synced_at"):
                    synced = True
                    break
                time.sleep(1.1)
            self.assertTrue(synced, "endpoint did not perform initial sync within 20s")

            s1, _, b1 = _http_call("GET", feed_url, headers={"X-Forwarded-For": "198.51.100.21"})
            self.assertEqual(s1, 200)
            self.assertIn("93.184.216.0/24", b1.decode("utf-8"))
            self.assertNotIn("192.0.2.44", b1.decode("utf-8"))

            updated = master.json(
                "PUT",
                f"/api/endpoints/{ep['id']}",
                {"vault_groups": "Extra_Ban"},
                expected_status=200,
            )
            self.assertIsNone(
                updated.get("last_synced_at"),
                "last_synced_at must be cleared when vault_groups changes",
            )

            s2, _, b2 = _http_call("GET", feed_url, headers={"X-Forwarded-For": "198.51.100.22"})
            self.assertEqual(s2, 200)
            self.assertNotIn(
                "93.184.216.0/24",
                b2.decode("utf-8"),
                "stale Main_Ban IPs must be evicted immediately after vault_groups change",
            )

            deadline2 = time.monotonic() + 20.0
            resynced = False
            while time.monotonic() < deadline2:
                eps = master.json("GET", "/api/endpoints", expected_status=200)
                cur = next(item for item in eps if item["id"] == ep["id"])
                if cur.get("last_synced_at"):
                    resynced = True
                    break
                time.sleep(1.1)
            self.assertTrue(resynced, "endpoint did not resync Extra_Ban within 20s")

            s3, _, b3 = _http_call("GET", feed_url, headers={"X-Forwarded-For": "198.51.100.23"})
            self.assertEqual(s3, 200)
            body3 = b3.decode("utf-8")
            self.assertIn("192.0.2.44/32", body3)
            self.assertNotIn("93.184.216.0/24", body3)
        finally:
            master.request("DELETE", f"/api/endpoints/{ep['id']}")

    @req("REQ-005", "REQ-010")
    def test_partially_authorized_endpoint_feed_403_and_no_sync_amplification(self) -> None:
        master: CanonicalClient = CTX["daemon"].client()
        vault: MockVaultServer = CTX["vault"]
        vault.tombstoned = False
        vault.offline = False

        vgroups = master.json("GET", "/api/vault-groups", expected_status=200)
        main_gid = next(g["id"] for g in vgroups if g["name"] == "Main_Ban")
        extra_gid = next(g["id"] for g in vgroups if g["name"] == "Extra_Ban")

        d_part = master.json(
            "POST", "/api/keys", {"name": "bb-partial-daughter"}, expected_status=(200, 201)
        )
        cd = CanonicalClient(master.base_url, d_part["api_key"], d_part["signing_secret"])
        ep_id = None
        try:
            master.json(
                "POST",
                f"/api/keys/{d_part['id']}/groups",
                {"vault_group_id": main_gid},
                expected_status=(200, 201),
            )
            perm_extra = master.json(
                "POST",
                f"/api/keys/{d_part['id']}/groups",
                {"vault_group_id": extra_gid},
                expected_status=(200, 201),
            )
            ep = cd.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "bb-partial-ep",
                    "vault_groups": "Main_Ban,Extra_Ban",
                    "ttl_seconds": 300,
                    "filter_bogons": False,
                },
                expected_status=(200, 201),
            )
            ep_id = ep["id"]
            feed_url = f"{master.base_url}{ep['feed_path']}"

            deadline = time.monotonic() + 20.0
            synced = False
            while time.monotonic() < deadline:
                eps = cd.json("GET", "/api/endpoints", expected_status=200)
                cur = next(item for item in eps if item["id"] == ep_id)
                if cur.get("last_synced_at"):
                    synced = True
                    break
                time.sleep(1.1)
            self.assertTrue(synced, "endpoint did not sync initially within 20s")

            s_ok, _, _ = _http_call("GET", feed_url, headers={"X-Forwarded-For": "198.51.100.31"})
            self.assertEqual(s_ok, 200)

            # Revoke Extra_Ban -> endpoint is now PartiallyAuthorized
            master.json(
                "DELETE",
                f"/api/keys/{d_part['id']}/groups/{perm_extra['id']}",
                expected_status=(200, 204),
            )

            s_forbid, _, _ = _http_call("GET", feed_url, headers={"X-Forwarded-For": "198.51.100.32"})
            self.assertEqual(s_forbid, 403)

            # Allow any in-flight tick to settle, then verify zero Vault /api/ips pulls over >15s tick window
            time.sleep(0.3)
            log_idx = len(vault.requests_log)
            time.sleep(17.5)
            ips_calls = [
                p for p in vault.requests_log[log_idx:] if p.startswith("/api/ips")
            ]
            self.assertEqual(
                ips_calls,
                [],
                f"PartiallyAuthorized endpoint must not pull Vault on every 15s tick: {ips_calls}",
            )

            # Restoring Extra_Ban recovers cleanly on next sync tick
            restore_idx = len(vault.requests_log)
            master.json(
                "POST",
                f"/api/keys/{d_part['id']}/groups",
                {"vault_group_id": extra_gid},
                expected_status=(200, 201),
            )
            sync_deadline = time.monotonic() + 22.0
            vault_synced = False
            while time.monotonic() < sync_deadline:
                if any(p.startswith("/api/ips") for p in vault.requests_log[restore_idx:]):
                    vault_synced = True
                    break
                time.sleep(0.5)
            self.assertTrue(vault_synced, "sync tick did not pull Vault after grant restoration")
            time.sleep(0.3)

            recovered = False
            for attempt in range(5):
                s_rec, _, b_rec = _http_call(
                    "GET",
                    feed_url,
                    headers={"X-Forwarded-For": f"198.51.100.{33 + attempt}"},
                )
                if s_rec == 200 and b"93.184.216.0/24" in b_rec:
                    recovered = True
                    break
                time.sleep(0.5)
            self.assertTrue(recovered, "endpoint did not recover after grant restoration")
        finally:
            if ep_id:
                master.request("DELETE", f"/api/endpoints/{ep_id}")
            master.request("DELETE", f"/api/keys/{d_part['id']}")
