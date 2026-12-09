import io
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta

import app as foodshare_app


class FoodShareWorkflowTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_foodshare.db")
        self.upload_dir = os.path.join(self.tmp_dir.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)

        foodshare_app.app.config["TESTING"] = True
        foodshare_app.app.config["DATABASE_PATH"] = self.db_path
        foodshare_app.app.config["UPLOAD_FOLDER"] = self.upload_dir
        foodshare_app.init_db()

        self.client = foodshare_app.app.test_client()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _get_csrf(self, client=None):
        c = client or self.client
        resp = c.get("/api/csrf-token")
        self.assertEqual(resp.status_code, 200)
        return resp.get_json()["csrf_token"]

    def _register_and_login(self, name, email, role, password="Password123"):
        c = foodshare_app.app.test_client()
        token = self._get_csrf(c)
        resp = c.post(
            "/api/register",
            json={
                "name": name,
                "email": email,
                "password": password,
                "role": role,
                "phone": "+91 9876543210",
            },
            headers={"X-CSRFToken": token},
        )
        if resp.status_code == 201 and resp.get_json().get("csrf_token"):
            token = resp.get_json()["csrf_token"]
        return c, resp, token

    def _login_admin(self):
        c = foodshare_app.app.test_client()
        token = self._get_csrf(c)
        resp = c.post(
            "/api/login",
            json={
                "email": foodshare_app.app.config["DEFAULT_ADMIN_EMAIL"],
                "password": foodshare_app.app.config["DEFAULT_ADMIN_PASS"],
            },
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(resp.status_code, 200)
        return c, resp.get_json()["csrf_token"]

    def test_01_public_registration_blocks_admin_and_duplicate_email(self):
        # Cannot register as Admin publicly
        _, admin_attempt, _ = self._register_and_login("Fake Admin", "fake@example.com", "Admin")
        self.assertEqual(admin_attempt.status_code, 403)

        # Valid Donor registration works
        _, resp1, _ = self._register_and_login("Donor One", "donor1@example.com", "Donor")
        self.assertEqual(resp1.status_code, 201)
        data1 = resp1.get_json()
        self.assertNotIn("password_hash", data1["user"])

        # Duplicate email rejected
        _, resp2, _ = self._register_and_login("Donor Dup", "donor1@example.com", "Donor")
        self.assertEqual(resp2.status_code, 409)

    def test_02_csrf_protection_enforced(self):
        resp = self.client.post(
            "/api/login",
            json={"email": "admin@foodshare.local", "password": "Admin@123"},
        )
        self.assertEqual(resp.status_code, 400)

    def test_03_login_logout_and_role_access(self):
        donor_c, resp, donor_token = self._register_and_login("Donor User", "d@example.com", "Donor")
        self.assertEqual(resp.status_code, 201)

        # Donor cannot access admin stats
        admin_stats = donor_c.get("/api/admin/stats")
        self.assertEqual(admin_stats.status_code, 403)

        # Logout clears session
        out = donor_c.post("/api/logout", headers={"X-CSRFToken": donor_token})
        self.assertEqual(out.status_code, 200)
        self.assertEqual(donor_c.get("/api/me").get_json()["authenticated"], False)

    def test_04_full_donation_approval_and_single_ngo_assignment_workflow(self):
        donor_c, _, donor_token = self._register_and_login("Green Kitchen", "kitchen@example.com", "Donor")
        ngo1_c, _, ngo1_token = self._register_and_login("Hope NGO", "ngo1@example.com", "NGO")
        ngo2_c, _, ngo2_token = self._register_and_login("Care NGO", "ngo2@example.com", "NGO")
        admin_c, admin_token = self._login_admin()

        future_dt = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M")
        today_dt = datetime.now().strftime("%Y-%m-%d")

        # 1. Valid PNG magic bytes upload by Donor
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        create_resp = donor_c.post(
            "/api/donations",
            data={
                "food_name": "Fresh Veg Pulao",
                "category": "Cooked meal",
                "quantity": "30 plates",
                "freshness": "Freshly Prepared",
                "packed_date": today_dt,
                "expiry_date": future_dt,
                "location": "Indiranagar, Bengaluru",
                "contact": "+91 9988776655",
                "allergens": "None",
                "notes": "Packed in insulated trays",
                "food_image": (io.BytesIO(png_bytes), "pulao.png"),
            },
            content_type="multipart/form-data",
            headers={"X-CSRFToken": donor_token},
        )
        self.assertEqual(create_resp.status_code, 201)
        donation_id = create_resp.get_json()["id"]
        self.assertTrue(create_resp.get_json()["img_url"].startswith("/static/uploads/"))

        # 2. Invalid image magic bytes rejected
        bad_upload = donor_c.post(
            "/api/donations",
            data={
                "food_name": "Bad File",
                "category": "Bakery",
                "quantity": "5 loaves",
                "freshness": "Fresh",
                "expiry_date": future_dt,
                "location": "MG Road",
                "contact": "9998887776",
                "food_image": (io.BytesIO(b"not-an-image-script"), "evil.png"),
            },
            content_type="multipart/form-data",
            headers={"X-CSRFToken": donor_token},
        )
        self.assertEqual(bad_upload.status_code, 400)

        # 3. NGO cannot see or request Pending donation
        ngo_list = ngo1_c.get("/api/donations").get_json()
        self.assertEqual(len(ngo_list), 0)
        early_req = ngo1_c.post(
            f"/api/donations/{donation_id}/request",
            json={"pickup_note": "Early"},
            headers={"X-CSRFToken": ngo1_token},
        )
        self.assertEqual(early_req.status_code, 400)

        # 4. Admin approves donation
        approve_don = admin_c.post(
            f"/api/admin/donations/{donation_id}/decision",
            json={"decision": "Approved"},
            headers={"X-CSRFToken": admin_token},
        )
        self.assertEqual(approve_don.status_code, 200)

        # 5. Two NGOs submit pickup requests; duplicate by same NGO blocked
        r1 = ngo1_c.post(
            f"/api/donations/{donation_id}/request",
            json={"pickup_note": "Arriving at 6 PM"},
            headers={"X-CSRFToken": ngo1_token},
        )
        self.assertEqual(r1.status_code, 201)
        req1_id = r1.get_json()["id"]

        dup = ngo1_c.post(
            f"/api/donations/{donation_id}/request",
            json={"pickup_note": "Duplicate"},
            headers={"X-CSRFToken": ngo1_token},
        )
        self.assertEqual(dup.status_code, 409)

        r2 = ngo2_c.post(
            f"/api/donations/{donation_id}/request",
            json={"pickup_note": "Arriving at 5:30 PM"},
            headers={"X-CSRFToken": ngo2_token},
        )
        self.assertEqual(r2.status_code, 201)
        req2_id = r2.get_json()["id"]

        # 6. Admin approves NGO 1 -> NGO 2 automatically declined
        assign = admin_c.post(
            f"/api/admin/requests/{req1_id}/approve",
            headers={"X-CSRFToken": admin_token},
        )
        self.assertEqual(assign.status_code, 200)

        # Approving NGO 2 afterwards is blocked
        assign2 = admin_c.post(
            f"/api/admin/requests/{req2_id}/approve",
            headers={"X-CSRFToken": admin_token},
        )
        self.assertIn(assign2.status_code, (400, 409))

        # Verify NGO 1 sees Approved and NGO 2 sees Declined
        ngo1_reqs = ngo1_c.get("/api/requests/my").get_json()
        ngo2_reqs = ngo2_c.get("/api/requests/my").get_json()
        self.assertEqual(ngo1_reqs[0]["request_status"], "Approved")
        self.assertEqual(ngo2_reqs[0]["request_status"], "Declined")

    def test_05_feedback_and_admin_stats(self):
        req_c, _, req_token = self._register_and_login("Community User", "req@example.com", "Requester")
        admin_c, admin_token = self._login_admin()

        fb_resp = req_c.post(
            "/api/feedback",
            json={"name": "Community User", "rating": 5, "message": "Very fast and helpful food rescue!"},
            headers={"X-CSRFToken": req_token},
        )
        self.assertEqual(fb_resp.status_code, 201)

        fb_list = self.client.get("/api/feedback").get_json()
        self.assertEqual(fb_list["total"], 1)
        self.assertEqual(fb_list["avg_rating"], 5.0)

        stats = admin_c.get("/api/admin/stats").get_json()
        self.assertEqual(stats["total_requesters"], 1)
        self.assertEqual(stats["total_feedback"], 1)

    def test_06_all_html_pages_and_profile_update(self):
        # Public pages
        for route in ["/", "/login", "/register", "/feedback"]:
            r = self.client.get(route)
            self.assertEqual(r.status_code, 200, f"Failed GET {route}")

        # Role pages & RBAC
        donor_c, _, _ = self._register_and_login("Donor UI", "donorui@example.com", "Donor")
        self.assertEqual(donor_c.get("/donor/dashboard").status_code, 200)
        self.assertEqual(donor_c.get("/profile").status_code, 200)
        self.assertEqual(donor_c.get("/admin/dashboard").status_code, 403)

        ngo_c, _, _ = self._register_and_login("NGO UI", "ngoui@example.com", "NGO")
        self.assertEqual(ngo_c.get("/ngo/dashboard").status_code, 200)

        req_c, _, _ = self._register_and_login("Req UI", "requi@example.com", "Requester")
        self.assertEqual(req_c.get("/requester/dashboard").status_code, 200)

        admin_c, _ = self._login_admin()
        self.assertEqual(admin_c.get("/admin/dashboard").status_code, 200)

        # Profile update via HTML form with CSRF token
        prof_page = donor_c.get("/profile").get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', prof_page)
        self.assertIsNotNone(match)
        form_csrf = match.group(1)
        upd = donor_c.post(
            "/profile",
            data={
                "csrf_token": form_csrf,
                "action": "update_profile",
                "name": "Donor UI Updated",
                "phone": "+91 9000011111",
                "organization": "Fresh Meals Trust",
                "address": "Koramangala, Bengaluru",
            },
            follow_redirects=True,
        )
        self.assertEqual(upd.status_code, 200)
        self.assertIn("Donor UI Updated", upd.get_data(as_text=True))

    def test_07_rejection_filters_cancel_complete_user_toggle_and_notifications(self):
        donor_c, _, donor_token = self._register_and_login("Bakery Donor", "bakery@example.com", "Donor")
        ngo_c, _, ngo_token = self._register_and_login("City Shelter", "shelter@example.com", "NGO")
        req_c, _, req_token = self._register_and_login("Helper One", "helper@example.com", "Requester")
        admin_c, admin_token = self._login_admin()

        future_dt = (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")

        # Create 2 donations: one to reject, one to approve & complete
        d_rej = donor_c.post(
            "/api/donations",
            json={
                "food_name": "Stale Bread",
                "category": "Bakery",
                "quantity": "10 loaves",
                "freshness": "Fresh",
                "expiry_date": future_dt,
                "location": "Jayanagar",
                "contact": "9876543210",
            },
            headers={"X-CSRFToken": donor_token},
        ).get_json()["id"]

        d_ok = donor_c.post(
            "/api/donations",
            json={
                "food_name": "Whole Wheat Buns",
                "category": "Bakery",
                "quantity": "40 packs",
                "freshness": "Freshly Prepared",
                "expiry_date": future_dt,
                "location": "Whitefield",
                "contact": "9876543210",
            },
            headers={"X-CSRFToken": donor_token},
        ).get_json()["id"]

        # Reject d_rej with remarks
        rej_res = admin_c.post(
            f"/api/admin/donations/{d_rej}/decision",
            json={"decision": "Rejected", "remarks": "Insufficient freshness details"},
            headers={"X-CSRFToken": admin_token},
        )
        self.assertEqual(rej_res.status_code, 200)

        # Approve d_ok
        app_res = admin_c.post(
            f"/api/admin/donations/{d_ok}/decision",
            json={"decision": "Approved"},
            headers={"X-CSRFToken": admin_token},
        )
        self.assertEqual(app_res.status_code, 200)

        # Search & filter checks for NGO
        filtered = ngo_c.get("/api/donations?q=buns&category=Bakery&location=whitefield").get_json()
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["id"], d_ok)

        # Requester submits then cancels a pending request
        r_cancel = req_c.post(
            f"/api/donations/{d_ok}/request",
            json={"pickup_note": "Will try to come"},
            headers={"X-CSRFToken": req_token},
        )
        self.assertEqual(r_cancel.status_code, 201)
        cancel_res = req_c.post(
            f"/api/requests/{r_cancel.get_json()['id']}/cancel",
            headers={"X-CSRFToken": req_token},
        )
        self.assertEqual(cancel_res.status_code, 200)

        # NGO requests and gets assigned, then marks Collected
        ngo_req = ngo_c.post(
            f"/api/donations/{d_ok}/request",
            json={"pickup_note": "Pickup van ready"},
            headers={"X-CSRFToken": ngo_token},
        ).get_json()["id"]
        self.assertEqual(
            admin_c.post(
                f"/api/admin/requests/{ngo_req}/approve",
                headers={"X-CSRFToken": admin_token},
            ).status_code,
            200,
        )
        self.assertEqual(
            ngo_c.post(
                f"/api/donations/{d_ok}/complete",
                headers={"X-CSRFToken": ngo_token},
            ).status_code,
            200,
        )
        self.assertEqual(
            donor_c.get(f"/api/donations/{d_ok}").get_json()["status"],
            "Collected",
        )

        # Notifications check + mark all read
        notifs = donor_c.get("/api/notifications").get_json()
        self.assertGreaterEqual(len(notifs), 2)
        self.assertEqual(
            donor_c.post("/api/notifications/read-all", headers={"X-CSRFToken": donor_token}).status_code,
            200,
        )

        # Admin deactivates Requester -> Requester session invalidated
        users = admin_c.get("/api/admin/users?role=Requester").get_json()
        req_user_id = users[0]["id"]
        tog = admin_c.post(
            f"/api/admin/users/{req_user_id}/toggle-status",
            headers={"X-CSRFToken": admin_token},
        )
        self.assertEqual(tog.status_code, 200)
        self.assertEqual(tog.get_json()["is_active"], 0)
        self.assertEqual(req_c.get("/api/donations").status_code, 401)

    def test_08_re_request_after_cancel_date_validation_password_change_and_headers(self):
        donor_c, _, donor_token = self._register_and_login("Chef Ali", "ali@example.com", "Donor", "OldPass123")
        ngo_c, _, ngo_token = self._register_and_login("Aid Foundation", "aid@example.com", "NGO")
        admin_c, admin_token = self._login_admin()

        # Security headers present
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(home_resp.headers.get("X-Frame-Options"), "SAMEORIGIN")

        # Past expiry rejected
        past_dt = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        bad_date = donor_c.post(
            "/api/donations",
            json={
                "food_name": "Expired Pasta",
                "category": "Cooked meal",
                "quantity": "5 boxes",
                "freshness": "Fresh",
                "expiry_date": past_dt,
                "location": "HSR Layout",
                "contact": "9876500000",
            },
            headers={"X-CSRFToken": donor_token},
        )
        self.assertEqual(bad_date.status_code, 400)

        # Valid donation -> approve -> NGO requests -> cancels -> re-requests
        future_dt = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M")
        don_id = donor_c.post(
            "/api/donations",
            json={
                "food_name": "Sambar Rice",
                "category": "Cooked meal",
                "quantity": "20 packs",
                "freshness": "Fresh",
                "expiry_date": future_dt,
                "location": "BTM Layout",
                "contact": "9876500000",
            },
            headers={"X-CSRFToken": donor_token},
        ).get_json()["id"]
        admin_c.post(
            f"/api/admin/donations/{don_id}/decision",
            json={"decision": "Approved"},
            headers={"X-CSRFToken": admin_token},
        )

        req1 = ngo_c.post(
            f"/api/donations/{don_id}/request",
            json={"pickup_note": "First try"},
            headers={"X-CSRFToken": ngo_token},
        ).get_json()["id"]
        self.assertEqual(
            ngo_c.post(f"/api/requests/{req1}/cancel", headers={"X-CSRFToken": ngo_token}).status_code,
            200,
        )
        re_req = ngo_c.post(
            f"/api/donations/{don_id}/request",
            json={"pickup_note": "Second try"},
            headers={"X-CSRFToken": ngo_token},
        )
        self.assertEqual(re_req.status_code, 201)

        # Donor changes password via /profile and logs in with new password
        prof_html = donor_c.get("/profile").get_data(as_text=True)
        form_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', prof_html).group(1)
        pw_res = donor_c.post(
            "/profile",
            data={
                "csrf_token": form_csrf,
                "action": "change_password",
                "current_password": "OldPass123",
                "new_password": "NewPass456",
                "confirm_password": "NewPass456",
            },
            follow_redirects=True,
        )
        self.assertEqual(pw_res.status_code, 200)
        self.assertIn("Password changed successfully.", pw_res.get_data(as_text=True))

        fresh_c = foodshare_app.app.test_client()
        fresh_tok = self._get_csrf(fresh_c)
        login_new = fresh_c.post(
            "/api/login",
            json={"email": "ali@example.com", "password": "NewPass456"},
            headers={"X-CSRFToken": fresh_tok},
        )
        self.assertEqual(login_new.status_code, 200)


if __name__ == "__main__":
    unittest.main()
