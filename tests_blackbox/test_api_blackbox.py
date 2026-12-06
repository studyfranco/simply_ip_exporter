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

        fixed_ts = str(int(time.time()))
        hdrs = master.sign_headers("GET", "/api/auth/me", b"", timestamp=fixed_ts)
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

            # Endpoint CRUD + ownership isolation + Master reassignment (REQ-006)
            ep = ca.json(
                "POST",
                "/api/endpoints",
                {"name": "bb-ep-a", "vault_groups": "Main_Ban", "ttl_seconds": 300},
                expected_status=(200, 201),
            )
            ep_id = ep["id"]
            self.assertTrue(ep["token_secret"])
            self.assertIn("/feed/v1/", ep["feed_path"])
            self.assertIn(
                cb.request("PUT", f"/api/endpoints/{ep_id}", json_body={"name": "hijack"})[0],
                (403, 404),
            )
            self.assertIn(cb.request("DELETE", f"/api/endpoints/{ep_id}")[0], (403, 404))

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

            # Reassign endpoint to Master via PUT /api/endpoints/{id}/owner, revoke grant, delete Daughter A
            reassigned = master.json(
                "PUT",
                f"/api/endpoints/{ep_id}/owner",
                {"owner_key_id": master_row["id"]},
                expected_status=200,
            )
            self.assertEqual(reassigned["owner_key_id"], master_row["id"])
            master.json(
                "DELETE",
                f"/api/keys/{d_a['id']}/groups/{grant['id']}",
                expected_status=(200, 204),
            )
            master.json("DELETE", f"/api/keys/{d_a['id']}", expected_status=(200, 204))
            master.json("DELETE", f"/api/endpoints/{ep_id}", expected_status=(200, 204))
            ep_id = None

            logs = master.json("GET", "/api/audit-logs?limit=25", expected_status=200)
            self.assertTrue(len(logs) >= 1)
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
                "bound_ips": "127.0.0.1/32,10.10.0.0/16",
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
                time.sleep(0.5)
            self.assertIsNotNone(first_sync_at, "endpoint did not sync within 20s")

            # Contiguous CIDR merge (REQ-007) + filtered RFC1918/Bogon/Loopback (REQ-008)
            s_feed, hdrs, raw = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "10.10.1.1"}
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
                    headers={"If-None-Match": etag, "X-Forwarded-For": "10.10.1.2"},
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
                "GET", feed_url, headers={"X-Forwarded-For": "10.10.1.3"}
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
                time.sleep(0.5)
            self.assertTrue(diff_done, "differential sync did not advance last_synced_at")

            s_t, _, raw_t = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "10.10.1.4"}
            )
            self.assertEqual(s_t, 200)
            self.assertNotIn("93.184.217.99", raw_t.decode("utf-8"))

            # Vault outage keeps last-known-good feed cached (REQ-010)
            vault.offline = True
            s_out, _, raw_out = _http_call(
                "GET", feed_url, headers={"X-Forwarded-For": "10.10.1.5"}
            )
            self.assertEqual(s_out, 200)
            self.assertIn("93.184.216.0/24", raw_out.decode("utf-8"))
        finally:
            vault.offline = False
            vault.tombstoned = False
            master.request("DELETE", f"/api/endpoints/{ep['id']}")
