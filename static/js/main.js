window.FoodShare = (() => {
    const csrfMeta = () => document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

    function escapeHtml(value) {
        if (value === null || value === undefined) return "";
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function statusBadge(status) {
        const map = {
            Pending: { cls: "fs-badge-pending", icon: "bi-hourglass-split", label: "Pending Review" },
            Approved: { cls: "fs-badge-approved", icon: "bi-check-circle-fill", label: "Approved" },
            Requested: { cls: "fs-badge-requested", icon: "bi-truck", label: "Assigned for Pickup" },
            Rejected: { cls: "fs-badge-rejected", icon: "bi-x-circle-fill", label: "Rejected" },
            Declined: { cls: "fs-badge-declined", icon: "bi-slash-circle", label: "Declined" },
            Cancelled: { cls: "fs-badge-cancelled", icon: "bi-dash-circle", label: "Cancelled" },
            Collected: { cls: "fs-badge-collected", icon: "bi-bag-check-fill", label: "Collected" },
        };
        const info = map[status] || { cls: "fs-badge-cancelled", icon: "bi-info-circle", label: escapeHtml(status) };
        return `<span class="fs-badge ${info.cls}"><i class="bi ${info.icon}"></i>${info.label}</span>`;
    }

    function requestBadge(status) {
        if (status === "Approved") {
            return `<span class="fs-badge fs-badge-approved"><i class="bi bi-check-circle-fill"></i>Approved</span>`;
        }
        return statusBadge(status);
    }

    function toast(message, variant = "success") {
        const container = document.getElementById("fsToastContainer");
        if (!container) return;

        const colorMap = {
            success: "text-bg-success",
            danger: "text-bg-danger",
            warning: "text-bg-warning",
            info: "text-bg-dark",
        };
        const cls = colorMap[variant] || "text-bg-success";
        const el = document.createElement("div");
        el.className = `toast align-items-center ${cls} border-0 shadow`;
        el.setAttribute("role", "alert");
        el.innerHTML = `
            <div class="d-flex">
                <div class="toast-body fw-semibold">${escapeHtml(message)}</div>
                <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
            </div>
        `;
        container.appendChild(el);
        const bsToast = new bootstrap.Toast(el, { delay: 4000 });
        bsToast.show();
        el.addEventListener("hidden.bs.toast", () => el.remove());
    }

    async function api(url, options = {}) {
        const opts = { ...options };
        const headers = new Headers(opts.headers || {});
        const method = (opts.method || "GET").toUpperCase();

        if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
            headers.set("X-CSRFToken", csrfMeta());
        }
        if (opts.body && !(opts.body instanceof FormData) && !headers.has("Content-Type")) {
            headers.set("Content-Type", "application/json");
            if (typeof opts.body !== "string") {
                opts.body = JSON.stringify(opts.body);
            }
        }
        opts.headers = headers;

        const resp = await fetch(url, opts);
        let data = {};
        try {
            data = await resp.json();
        } catch (_err) {
            data = {};
        }
        if (!resp.ok) {
            const msg = data.error || `Request failed (${resp.status})`;
            throw new Error(msg);
        }
        return data;
    }

    async function loadNotifications() {
        const listEl = document.getElementById("fsNotifList");
        const badgeEl = document.getElementById("fsNotifBadge");
        if (!listEl) return;

        try {
            const items = await api("/api/notifications");
            const unread = items.filter((n) => n.is_read === 0).length;
            if (badgeEl) {
                badgeEl.textContent = unread;
                badgeEl.classList.toggle("d-none", unread === 0);
            }

            if (items.length === 0) {
                listEl.innerHTML = `<div class="p-3 text-center text-muted small">No notifications yet.</div>`;
                return;
            }

            listEl.innerHTML = items.map((n) => `
                <a href="${escapeHtml(n.link || '#')}"
                   class="dropdown-item py-2 px-3 border-bottom fs-notif-item ${n.is_read === 0 ? 'unread' : ''}"
                   data-notif-id="${n.id}" style="white-space: normal;">
                    <div class="d-flex justify-content-between align-items-start gap-2">
                        <strong class="small text-dark">${escapeHtml(n.title)}</strong>
                        ${n.is_read === 0 ? '<span class="badge bg-success rounded-pill" style="font-size:0.65rem;">New</span>' : ''}
                    </div>
                    <div class="small text-muted mt-1">${escapeHtml(n.message)}</div>
                    <div class="text-muted mt-1" style="font-size: 0.72rem;">${escapeHtml(n.created_formatted)}</div>
                </a>
            `).join("");

            listEl.querySelectorAll("[data-notif-id]").forEach((anchor) => {
                anchor.addEventListener("click", async () => {
                    const id = anchor.getAttribute("data-notif-id");
                    try {
                        await api(`/api/notifications/${id}/read`, { method: "POST" });
                    } catch (_e) {
                        // Non-blocking
                    }
                });
            });
        } catch (_err) {
            listEl.innerHTML = `<div class="p-3 text-center text-muted small">Unable to load notifications.</div>`;
        }
    }

    function initCommon() {
        document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const targetId = btn.getAttribute("data-toggle-password");
                const input = document.getElementById(targetId);
                if (!input) return;
                const isHidden = input.type === "password";
                input.type = isHidden ? "text" : "password";
                btn.innerHTML = isHidden ? '<i class="bi bi-eye-slash"></i>' : '<i class="bi bi-eye"></i>';
            });
        });

        const notifBell = document.getElementById("fsNotifDropdown");
        if (notifBell) {
            notifBell.addEventListener("show.bs.dropdown", loadNotifications);
        }

        const markAllBtn = document.getElementById("fsMarkAllReadBtn");
        if (markAllBtn) {
            markAllBtn.addEventListener("click", async (e) => {
                e.preventDefault();
                e.stopPropagation();
                try {
                    await api("/api/notifications/read-all", { method: "POST" });
                    await loadNotifications();
                    toast("All notifications marked as read.", "info");
                } catch (err) {
                    toast(err.message, "danger");
                }
            });
        }
    }

    document.addEventListener("DOMContentLoaded", initCommon);

    return {
        api,
        toast,
        escapeHtml,
        statusBadge,
        requestBadge,
        loadNotifications,
    };
})();

