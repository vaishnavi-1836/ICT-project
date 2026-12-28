(() => {
  const TOKEN_KEY = "satd_jwt_token";
  const USER_KEY = "satd_user";

  const state = {
    token: localStorage.getItem(TOKEN_KEY) || "",
    user: null,
    activeView: "overview",
    liveEnabled: true,
    pollTimer: null,
    logsPage: 1,
    logsTotal: 0,
    logsLimit: 20,
    alertsCache: [],
    charts: {
      traffic: null,
      methods: null,
      severity: null,
    },
  };

  if (!state.token) {
    window.location.href = "/login";
    return;
  }

  // ---------------------------------------------------------------------------
  // Utilities
  // ---------------------------------------------------------------------------
  function escapeHtml(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function toast(message, type = "ok") {
    const stack = document.getElementById("toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${type === "error" ? "error" : ""}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, { ...options, headers });
    if (res.status === 401 && !options.allowUnauthorized) {
      toast("Session expired or unauthorized. Redirecting to login...", "error");
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);
      setTimeout(() => (window.location.href = "/login"), 900);
      throw new Error("Unauthorized");
    }
    return res;
  }

  function statusCodeBadge(code) {
    const num = Number(code);
    let cls = "badge-purple";
    if (num >= 200 && num < 300) cls = "badge-success";
    else if (num >= 400 && num < 500) cls = "badge-high";
    else if (num >= 500) cls = "badge-critical";
    return `<span class="badge ${cls}">${num}</span>`;
  }

  function methodBadge(method) {
    const m = String(method || "GET").toLowerCase();
    return `<span class="badge badge-${escapeHtml(m)}">${escapeHtml(method)}</span>`;
  }

  function shortTs(ts) {
    if (!ts) return "—";
    return escapeHtml(String(ts).replace("T", " ").slice(0, 19));
  }

  function isAdmin() {
    return state.user?.role === "admin";
  }

  // ---------------------------------------------------------------------------
  // Navigation & Views
  // ---------------------------------------------------------------------------
  const VIEW_TITLES = {
    overview: "Security Overview",
    logs: "API Access Monitoring Logs",
    alerts: "Threat Alert Management",
    blocked: "Blocked IP Addresses",
    logins: "Authentication & Login History",
    email: "Gmail Security Alerts",
    reports: "Reports & Audit Exports",
    tester: "Live API Security Sandbox",
    users: "Users & RBAC Management",
  };

  function switchView(view) {
    if (view === "users" && !isAdmin()) {
      toast("Admin privileges required to manage users.", "error");
      return;
    }
    state.activeView = view;
    document.querySelectorAll(".view-panel").forEach((el) => el.classList.add("hidden"));
    document.getElementById(`view-${view}`)?.classList.remove("hidden");
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === view);
    });
    document.getElementById("topbar-title").textContent = VIEW_TITLES[view] || "Dashboard";
    document.getElementById("sidebar").classList.remove("open");
    refreshCurrentView(false);
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.goto));
  });
  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  // Modal close handlers
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.close)?.classList.add("hidden");
    });
  });
  document.querySelectorAll(".modal-backdrop").forEach((bd) => {
    bd.addEventListener("click", (e) => {
      if (e.target === bd) bd.classList.add("hidden");
    });
  });

  // ---------------------------------------------------------------------------
  // Charts (Royal Purple, Lavender Mist, Electric Lime)
  // ---------------------------------------------------------------------------
  function renderOverviewCharts(charts) {
    if (typeof Chart === "undefined") return;

    // 1. Traffic Line Area Chart
    const ctxTraffic = document.getElementById("chart-traffic").getContext("2d");
    if (state.charts.traffic) {
      state.charts.traffic.data.labels = charts.traffic_labels;
      state.charts.traffic.data.datasets[0].data = charts.traffic_success;
      state.charts.traffic.data.datasets[1].data = charts.traffic_failed;
      state.charts.traffic.update("none");
    } else {
      state.charts.traffic = new Chart(ctxTraffic, {
        type: "line",
        data: {
          labels: charts.traffic_labels,
          datasets: [
            {
              label: "Successful (2xx/3xx)",
              data: charts.traffic_success,
              borderColor: "#351078",
              backgroundColor: "rgba(53, 16, 120, 0.14)",
              borderWidth: 2.5,
              tension: 0.35,
              fill: true,
              pointRadius: 3,
              pointBackgroundColor: "#351078",
            },
            {
              label: "Failed / Blocked (4xx/5xx)",
              data: charts.traffic_failed,
              borderColor: "#B5EB00",
              backgroundColor: "rgba(198, 255, 0, 0.22)",
              borderWidth: 2.5,
              tension: 0.35,
              fill: true,
              pointRadius: 3,
              pointBackgroundColor: "#351078",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { position: "top", labels: { boxWidth: 12, font: { weight: "600" } } },
          },
          scales: {
            y: { beginAtZero: true, grid: { color: "#F2ECFF" }, ticks: { precision: 0 } },
            x: { grid: { display: false } },
          },
        },
      });
    }

    // 2. HTTP Methods Doughnut
    const methodLabels = charts.methods.map((m) => m.http_method);
    const methodCounts = charts.methods.map((m) => m.cnt);
    const ctxMethods = document.getElementById("chart-methods").getContext("2d");
    if (state.charts.methods) {
      state.charts.methods.data.labels = methodLabels;
      state.charts.methods.data.datasets[0].data = methodCounts;
      state.charts.methods.update("none");
    } else {
      state.charts.methods = new Chart(ctxMethods, {
        type: "doughnut",
        data: {
          labels: methodLabels,
          datasets: [
            {
              data: methodCounts,
              backgroundColor: ["#351078", "#C6FF00", "#6B38D4", "#A78BFA", "#1B0A3C"],
              borderWidth: 2,
              borderColor: "#FFFFFF",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "62%",
          plugins: {
            legend: { position: "bottom", labels: { boxWidth: 12, font: { weight: "600" } } },
          },
        },
      });
    }

    // 3. Threat Severity Bar Chart
    const sevOrder = ["critical", "high", "medium", "low"];
    const sevMap = Object.fromEntries(charts.severities.map((s) => [String(s.severity).toLowerCase(), s.cnt]));
    const sevValues = sevOrder.map((k) => Number(sevMap[k] || 0));
    const ctxSev = document.getElementById("chart-severity").getContext("2d");
    if (state.charts.severity) {
      state.charts.severity.data.datasets[0].data = sevValues;
      state.charts.severity.update("none");
    } else {
      state.charts.severity = new Chart(ctxSev, {
        type: "bar",
        data: {
          labels: ["Critical", "High", "Medium", "Low"],
          datasets: [
            {
              label: "Threat Alerts",
              data: sevValues,
              backgroundColor: ["#DC2626", "#EA580C", "#FACC15", "#351078"],
              borderRadius: 8,
              maxBarThickness: 56,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            y: { beginAtZero: true, grid: { color: "#F2ECFF" }, ticks: { precision: 0 } },
            x: { grid: { display: false } },
          },
        },
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Load Overview
  // ---------------------------------------------------------------------------
  async function loadOverview(isPoll = false) {
    const res = await apiFetch("/api/dashboard/overview", {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    const k = data.kpis;

    document.getElementById("kpi-total-req").textContent = k.total_requests;
    document.getElementById("kpi-latency").textContent = `Avg latency: ${k.avg_latency_ms} ms`;
    document.getElementById("kpi-success-req").textContent = k.successful_requests;
    document.getElementById("kpi-failed-req").textContent = k.failed_requests;
    document.getElementById("kpi-total-threats").textContent = k.total_threats;
    document.getElementById("kpi-open-threats").textContent = `${k.open_threats} open alert${k.open_threats === 1 ? "" : "s"}`;
    document.getElementById("kpi-suspicious-ips").textContent = k.suspicious_ips;
    document.getElementById("kpi-blocked-ips").textContent = k.blocked_ips;
    document.getElementById("overview-updated-at").textContent = `Updated ${String(data.generated_at).slice(11, 19)} UTC`;

    // Sidebar badge
    const badge = document.getElementById("nav-open-alerts-badge");
    if (k.open_threats > 0) {
      badge.textContent = k.open_threats;
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    // Topbar status pills
    const dbPill = document.getElementById("db-pill");
    dbPill.textContent = `DB: ${String(data.database.engine).toUpperCase()}`;
    dbPill.className = `status-pill ${data.database.connected ? "ok" : "warn"}`;

    const smtpPill = document.getElementById("smtp-pill");
    smtpPill.textContent = data.email_stats.configured ? "Gmail: Active" : "Gmail: App Pwd Needed";
    smtpPill.className = `status-pill ${data.email_stats.configured ? "ok" : "warn"}`;

    renderOverviewCharts(data.charts);

    // Top suspicious IPs
    const ipBody = document.getElementById("overview-suspicious-tbody");
    ipBody.innerHTML = data.top_suspicious_ips.length
      ? data.top_suspicious_ips
          .map(
            (row) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(row.ip_address)}</strong></td>
            <td>${Number(row.alert_count)}</td>
            <td><span class="badge badge-${escapeHtml(row.top_severity)}">${escapeHtml(row.top_severity)}</span></td>
            <td>${row.is_blocked ? '<span class="badge badge-blocked">Blocked</span>' : '<span class="badge badge-open">Active</span>'}</td>
            <td>
              ${
                isAdmin()
                  ? row.is_blocked
                    ? `<button class="btn btn-ghost btn-sm" data-unblock="${escapeHtml(row.ip_address)}">Unblock</button>`
                    : `<button class="btn btn-danger btn-sm" data-quick-block="${escapeHtml(row.ip_address)}">Block</button>`
                  : '<span style="color:var(--ink-subtle);font-size:12px;">Read-only</span>'
              }
            </td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="5" class="empty-state">No suspicious IPs detected yet.</td></tr>';

    // Recent alerts
    const alertsBody = document.getElementById("overview-alerts-tbody");
    alertsBody.innerHTML = data.recent_alerts.length
      ? data.recent_alerts
          .map(
            (a) => `
          <tr>
            <td class="mono" style="font-size:12px;font-weight:600;">${escapeHtml(a.threat_type)}</td>
            <td class="mono">${escapeHtml(a.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><span class="badge badge-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span></td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="empty-state">No alerts recorded.</td></tr>';

    // Recent logins
    const loginsBody = document.getElementById("overview-logins-tbody");
    loginsBody.innerHTML = data.recent_logins.length
      ? data.recent_logins
          .map(
            (l) => `
          <tr>
            <td class="truncate">${escapeHtml(l.identifier)}</td>
            <td class="mono">${escapeHtml(l.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(l.status)}">${escapeHtml(l.status)}</span></td>
            <td class="mono" style="font-size:11.5px;">${shortTs(l.created_at)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="empty-state">No login events yet.</td></tr>';

    // Attach quick block / unblock buttons
    ipBody.querySelectorAll("[data-quick-block]").forEach((btn) => {
      btn.addEventListener("click", () => blockIp(btn.dataset.quickBlock, "Blocked from suspicious IP overview", "SUSPICIOUS_IP", 30));
    });
    ipBody.querySelectorAll("[data-unblock]").forEach((btn) => {
      btn.addEventListener("click", () => unblockIp(btn.dataset.unblock));
    });
  }

  // ---------------------------------------------------------------------------
  // Load API Logs
  // ---------------------------------------------------------------------------
  async function loadLogs(isPoll = false) {
    const params = new URLSearchParams({
      page: String(state.logsPage),
      limit: String(state.logsLimit),
    });
    const search = document.getElementById("logs-search").value.trim();
    const method = document.getElementById("logs-method").value;
    const status = document.getElementById("logs-status").value;
    const threatOnly = document.getElementById("logs-threat-only").checked;
    if (search) params.set("search", search);
    if (method) params.set("method", method);
    if (status) params.set("status", status);
    if (threatOnly) params.set("threat_only", "1");

    const res = await apiFetch(`/api/logs?${params}`, {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    state.logsTotal = data.total;

    const tbody = document.getElementById("logs-tbody");
    tbody.innerHTML = data.logs.length
      ? data.logs
          .map(
            (l) => `
          <tr>
            <td class="mono">#${l.id}</td>
            <td>${methodBadge(l.http_method)}</td>
            <td class="mono truncate" title="${escapeHtml(l.endpoint)}">${escapeHtml(l.endpoint)}</td>
            <td>${statusCodeBadge(l.status_code)}</td>
            <td class="mono">${escapeHtml(l.ip_address)}</td>
            <td class="mono">${Number(l.response_time_ms).toFixed(1)} ms</td>
            <td>${escapeHtml(l.username || (l.is_authenticated ? "JWT User" : "Anonymous"))}</td>
            <td>${l.threat_flag ? '<span class="badge badge-critical">Threat</span>' : '<span class="badge badge-resolved">Clean</span>'}</td>
            <td class="mono" style="font-size:11.5px;">${shortTs(l.created_at)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="9" class="empty-state">No API logs match your current filters.</td></tr>';

    const maxPage = Math.max(1, Math.ceil(data.total / state.logsLimit));
    document.getElementById("logs-page-info").textContent = `Page ${state.logsPage} of ${maxPage} · ${data.total} total logs`;
    document.getElementById("logs-prev").disabled = state.logsPage <= 1;
    document.getElementById("logs-next").disabled = state.logsPage >= maxPage;
  }

  // ---------------------------------------------------------------------------
  // Load Threat Alerts
  // ---------------------------------------------------------------------------
  async function loadAlerts(isPoll = false) {
    const params = new URLSearchParams({ limit: "60" });
    const search = document.getElementById("alerts-search").value.trim();
    const sev = document.getElementById("alerts-severity").value;
    const status = document.getElementById("alerts-status").value;
    if (search) params.set("search", search);
    if (sev) params.set("severity", sev);
    if (status) params.set("status", status);

    const res = await apiFetch(`/api/alerts?${params}`, {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    state.alertsCache = data.alerts;

    const tbody = document.getElementById("alerts-tbody");
    tbody.innerHTML = data.alerts.length
      ? data.alerts
          .map(
            (a) => `
          <tr>
            <td class="mono">#${a.id}</td>
            <td class="mono" style="font-size:12px;font-weight:700;">${escapeHtml(a.threat_type)}</td>
            <td><span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td class="mono">${escapeHtml(a.ip_address)}</td>
            <td class="truncate" title="${escapeHtml(a.action_taken)}">${escapeHtml(a.action_taken)}</td>
            <td><span class="badge badge-${escapeHtml(a.email_status)}">${escapeHtml(String(a.email_status).replace("_", " "))}</span></td>
            <td><span class="badge badge-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span></td>
            <td class="mono" style="font-size:11.5px;">${shortTs(a.created_at)}</td>
            <td>
              <div style="display:flex;gap:5px;flex-wrap:nowrap;">
                <button class="btn btn-ghost btn-sm" data-view-alert="${a.id}">View</button>
                ${
                  a.status !== "resolved"
                    ? `<button class="btn btn-lime btn-sm" data-resolve-alert="${a.id}">Resolve</button>`
                    : ""
                }
                ${
                  isAdmin()
                    ? `<button class="btn btn-danger btn-sm" data-del-alert="${a.id}" title="Delete">Del</button>`
                    : ""
                }
              </div>
            </td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="9" class="empty-state">No threat alerts found.</td></tr>';

    tbody.querySelectorAll("[data-view-alert]").forEach((btn) => {
      btn.addEventListener("click", () => openAlertDetail(Number(btn.dataset.viewAlert)));
    });
    tbody.querySelectorAll("[data-resolve-alert]").forEach((btn) => {
      btn.addEventListener("click", () => updateAlertStatus(Number(btn.dataset.resolveAlert), "resolved"));
    });
    tbody.querySelectorAll("[data-del-alert]").forEach((btn) => {
      btn.addEventListener("click", () => deleteAlert(Number(btn.dataset.delAlert)));
    });
  }

  function openAlertDetail(alertId) {
    const a = state.alertsCache.find((x) => Number(x.id) === alertId);
    if (!a) return;
    document.getElementById("alert-modal-title").textContent = `Alert #${a.id} — ${a.threat_type}`;
    document.getElementById("alert-modal-body").innerHTML = `
      <dl class="info-kv">
        <dt>Threat Type</dt><dd class="mono"><strong>${escapeHtml(a.threat_type)}</strong></dd>
        <dt>Severity</dt><dd><span class="badge badge-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></dd>
        <dt>Status</dt><dd><span class="badge badge-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span></dd>
        <dt>Suspicious IP</dt><dd class="mono">${escapeHtml(a.ip_address)}</dd>
        <dt>Endpoint</dt><dd class="mono">${escapeHtml(a.endpoint || "N/A")}</dd>
        <dt>Request Details</dt><dd>${escapeHtml(a.request_details)}</dd>
        <dt>Action Taken</dt><dd>${escapeHtml(a.action_taken)}</dd>
        <dt>Email Status</dt><dd><span class="badge badge-${escapeHtml(a.email_status)}">${escapeHtml(a.email_status)}</span></dd>
        ${a.email_error ? `<dt>Email Note</dt><dd>${escapeHtml(a.email_error)}</dd>` : ""}
        <dt>Detected At (UTC)</dt><dd class="mono">${shortTs(a.created_at)}</dd>
        ${a.resolved_by_name ? `<dt>Resolved By</dt><dd>${escapeHtml(a.resolved_by_name)} (${shortTs(a.resolved_at)})</dd>` : ""}
      </dl>
      <div style="display:flex;gap:8px;margin-top:18px;flex-wrap:wrap;">
        <button class="btn btn-ghost btn-sm" id="mdl-mark-inv" type="button">Mark Investigating</button>
        <button class="btn btn-lime btn-sm" id="mdl-mark-res" type="button">Mark Resolved</button>
        ${isAdmin() ? `<button class="btn btn-danger btn-sm" id="mdl-block-ip" type="button">Block IP ${escapeHtml(a.ip_address)}</button>` : ""}
      </div>
    `;
    document.getElementById("mdl-mark-inv").onclick = async () => {
      await updateAlertStatus(a.id, "investigating");
      document.getElementById("alert-modal").classList.add("hidden");
    };
    document.getElementById("mdl-mark-res").onclick = async () => {
      await updateAlertStatus(a.id, "resolved");
      document.getElementById("alert-modal").classList.add("hidden");
    };
    document.getElementById("mdl-block-ip")?.addEventListener("click", async () => {
      await blockIp(a.ip_address, `Blocked from Alert #${a.id}: ${a.threat_type}`, a.threat_type, 60);
      document.getElementById("alert-modal").classList.add("hidden");
    });
    document.getElementById("alert-modal").classList.remove("hidden");
  }

  async function updateAlertStatus(id, status) {
    const res = await apiFetch(`/api/alerts/${id}`, {
      method: "PUT",
      body: JSON.stringify({ status }),
    });
    const data = await res.json();
    if (!res.ok) return toast(data.error || "Failed to update alert", "error");
    toast(data.message);
    loadAlerts();
    loadOverview();
  }

  async function deleteAlert(id) {
    if (!confirm(`Delete threat alert #${id}?`)) return;
    const res = await apiFetch(`/api/alerts/${id}`, { method: "DELETE" });
    const data = await res.json();
    if (!res.ok) return toast(data.error || "Failed to delete alert", "error");
    toast(data.message);
    loadAlerts();
    loadOverview();
  }

  // ---------------------------------------------------------------------------
  // Blocked IPs
  // ---------------------------------------------------------------------------
  async function loadBlockedIps(isPoll = false) {
    const res = await apiFetch("/api/blocked-ips", {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    const tbody = document.getElementById("blocked-tbody");
    tbody.innerHTML = data.blocked_ips.length
      ? data.blocked_ips
          .map(
            (b) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(b.ip_address)}</strong></td>
            <td class="mono" style="font-size:12px;">${escapeHtml(b.threat_type)}</td>
            <td class="truncate" title="${escapeHtml(b.reason)}">${escapeHtml(b.reason)}</td>
            <td>${b.is_active ? '<span class="badge badge-blocked">Active</span>' : '<span class="badge badge-resolved">Released</span>'}</td>
            <td class="mono" style="font-size:11.5px;">${b.expires_at ? shortTs(b.expires_at) : "Permanent"}</td>
            <td>${escapeHtml(b.blocked_by_name || "Auto-Shield")}</td>
            <td>
              ${
                isAdmin() && b.is_active
                  ? `<button class="btn btn-ghost btn-sm" data-unblock-ip="${escapeHtml(b.ip_address)}">Unblock</button>`
                  : "—"
              }
            </td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="empty-state">No IP block records yet.</td></tr>';

    tbody.querySelectorAll("[data-unblock-ip]").forEach((btn) => {
      btn.addEventListener("click", () => unblockIp(btn.dataset.unblockIp));
    });
  }

  async function blockIp(ip, reason, threatType, durationMinutes) {
    const res = await apiFetch("/api/blocked-ips", {
      method: "POST",
      body: JSON.stringify({
        ip_address: ip,
        reason,
        threat_type: threatType,
        duration_minutes: durationMinutes,
      }),
    });
    const data = await res.json();
    if (!res.ok) return toast(data.error || "Failed to block IP", "error");
    toast(data.message);
    if (state.activeView === "blocked") loadBlockedIps();
    loadOverview();
  }

  async function unblockIp(ip) {
    const res = await apiFetch(`/api/blocked-ips/${encodeURIComponent(ip)}`, { method: "DELETE" });
    const data = await res.json();
    if (!res.ok) return toast(data.error || "Failed to unblock IP", "error");
    toast(data.message);
    if (state.activeView === "blocked") loadBlockedIps();
    loadOverview();
  }

  // ---------------------------------------------------------------------------
  // Login History
  // ---------------------------------------------------------------------------
  async function loadLogins(isPoll = false) {
    const params = new URLSearchParams({ limit: "80" });
    const status = document.getElementById("logins-status").value;
    const search = document.getElementById("logins-search").value.trim();
    if (status) params.set("status", status);
    if (search) params.set("search", search);

    const res = await apiFetch(`/api/login-history?${params}`, {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    const tbody = document.getElementById("logins-tbody");
    tbody.innerHTML = data.history.length
      ? data.history
          .map(
            (h) => `
          <tr>
            <td class="mono">#${h.id}</td>
            <td>${escapeHtml(h.identifier)}</td>
            <td class="mono">${escapeHtml(h.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(h.status)}">${escapeHtml(h.status)}</span></td>
            <td>${escapeHtml(h.failure_reason || "—")}</td>
            <td class="truncate" title="${escapeHtml(h.user_agent)}">${escapeHtml(h.user_agent || "—")}</td>
            <td class="mono" style="font-size:11.5px;">${shortTs(h.created_at)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="empty-state">No login history matches your filters.</td></tr>';
  }

  // ---------------------------------------------------------------------------
  // Email Alerts Status
  // ---------------------------------------------------------------------------
  async function loadEmailStatus(isPoll = false) {
    const res = await apiFetch("/api/admin/email-status", {
      headers: isPoll ? { "X-Dashboard-Poll": "1" } : {},
    });
    const data = await res.json();
    const cfg = data.config;
    const st = data.stats || {};

    document.getElementById("email-stat-sent").textContent = st.sent || 0;
    document.getElementById("email-stat-skipped").textContent = st.skipped_duplicate || 0;
    document.getElementById("email-stat-unconf").textContent = st.not_configured || 0;
    document.getElementById("email-stat-failed").textContent = st.failed || 0;

    document.getElementById("email-config-kv").innerHTML = `
      <dt>SMTP Status</dt><dd>${cfg.smtp_configured ? '<span class="badge badge-sent">Configured & Ready</span>' : '<span class="badge badge-not_configured">App Password Missing in .env</span>'}</dd>
      <dt>SMTP Server</dt><dd class="mono">${escapeHtml(cfg.smtp_host)}:${cfg.smtp_port} (STARTTLS)</dd>
      <dt>Sender Account</dt><dd class="mono">${escapeHtml(cfg.smtp_sender_masked)}</dd>
      <dt>Admin Recipient</dt><dd class="mono"><strong>${escapeHtml(cfg.alert_recipient)}</strong></dd>
      <dt>Alert Subject</dt><dd>${escapeHtml(data.subject)}</dd>
      <dt>Duplicate Cooldown</dt><dd>${cfg.alert_cooldown_seconds} seconds per (threat, IP)</dd>
      <dt>Rate Limit Rule</dt><dd>${cfg.rate_limit_requests} req / ${cfg.rate_limit_window_seconds}s</dd>
      <dt>Brute-Force Rule</dt><dd>${cfg.brute_force_threshold} failed logins / ${cfg.failed_login_window_minutes}m</dd>
    `;

    document.getElementById("email-events-list").innerHTML = data.monitored_events
      .map((ev) => `<span class="event-chip">${escapeHtml(ev)}</span>`)
      .join("");

    document.getElementById("email-deliveries-tbody").innerHTML = data.recent_deliveries.length
      ? data.recent_deliveries
          .map(
            (r) => `
          <tr>
            <td class="mono">#${r.id}</td>
            <td class="mono" style="font-size:12px;">${escapeHtml(r.threat_type)}</td>
            <td><span class="badge badge-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
            <td class="mono">${escapeHtml(r.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(r.email_status)}">${escapeHtml(String(r.email_status).replace("_", " "))}</span></td>
            <td class="truncate" title="${escapeHtml(r.email_error || "")}">${escapeHtml(r.email_error || (r.email_sent ? "Delivered to Admin Gmail" : "—"))}</td>
            <td class="mono" style="font-size:11.5px;">${shortTs(r.created_at)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="empty-state">No email dispatch logs yet.</td></tr>';
  }

  // ---------------------------------------------------------------------------
  // Reports Archive & Download Helpers
  // ---------------------------------------------------------------------------
  async function loadReports() {
    const res = await apiFetch("/api/reports/list");
    const data = await res.json();
    const tbody = document.getElementById("reports-tbody");
    tbody.innerHTML = data.reports.length
      ? data.reports
          .map(
            (r) => `
          <tr>
            <td class="mono">${escapeHtml(r.name)}</td>
            <td>${r.size_kb} KB</td>
            <td class="mono">${escapeHtml(r.modified_at)}</td>
          </tr>`
          )
          .join("")
      : '<tr><td colspan="3" class="empty-state">No generated reports yet. Click PDF or CSV export above.</td></tr>';
  }

  async function downloadProtectedFile(url, fallbackName) {
    const res = await apiFetch(url);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      return toast(err.error || "Download failed", "error");
    }
    const blob = await res.blob();
    const disp = res.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="?([^"]+)"?/i);
    const filename = match ? match[1] : fallbackName;
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
    toast(`Downloaded ${filename}`);
    if (state.activeView === "reports") loadReports();
  }

  // ---------------------------------------------------------------------------
  // Users & RBAC (Admin only)
  // ---------------------------------------------------------------------------
  async function loadUsers() {
    if (!isAdmin()) return;
    const res = await apiFetch("/api/users");
    const data = await res.json();
    const tbody = document.getElementById("users-tbody");
    tbody.innerHTML = data.users
      .map(
        (u) => `
        <tr>
          <td class="mono">#${u.id}</td>
          <td><strong>${escapeHtml(u.full_name)}</strong></td>
          <td class="mono" style="font-size:12px;">${escapeHtml(u.email)}</td>
          <td class="mono">${escapeHtml(u.username)}</td>
          <td>
            <select class="filter-input" data-user-role="${u.id}" style="min-width:105px;">
              <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
              <option value="analyst" ${u.role === "analyst" ? "selected" : ""}>analyst</option>
              <option value="user" ${u.role === "user" ? "selected" : ""}>user</option>
            </select>
          </td>
          <td>
            <select class="filter-input" data-user-active="${u.id}" style="min-width:105px;">
              <option value="1" ${u.is_active ? "selected" : ""}>Active</option>
              <option value="0" ${!u.is_active ? "selected" : ""}>Disabled</option>
            </select>
          </td>
          <td class="mono" style="font-size:11.5px;">${shortTs(u.last_login_at)}</td>
          <td><button class="btn btn-primary btn-sm" data-save-user="${u.id}" type="button">Save</button></td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-save-user]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.dataset.saveUser;
        const role = tbody.querySelector(`[data-user-role="${uid}"]`).value;
        const is_active = tbody.querySelector(`[data-user-active="${uid}"]`).value === "1";
        const r = await apiFetch(`/api/users/${uid}`, {
          method: "PUT",
          body: JSON.stringify({ role, is_active }),
        });
        const resp = await r.json();
        if (!r.ok) return toast(resp.error || "Update failed", "error");
        toast(resp.message);
        loadUsers();
      });
    });
  }

  // ---------------------------------------------------------------------------
  // Refresh Dispatcher
  // ---------------------------------------------------------------------------
  async function refreshCurrentView(isPoll = false) {
    try {
      if (state.activeView === "overview") await loadOverview(isPoll);
      else if (state.activeView === "logs") await loadLogs(isPoll);
      else if (state.activeView === "alerts") await loadAlerts(isPoll);
      else if (state.activeView === "blocked") await loadBlockedIps(isPoll);
      else if (state.activeView === "logins") await loadLogins(isPoll);
      else if (state.activeView === "email") await loadEmailStatus(isPoll);
      else if (state.activeView === "reports" && !isPoll) await loadReports();
      else if (state.activeView === "users" && !isPoll) await loadUsers();
    } catch {
      // Errors handled inside apiFetch
    }
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (state.liveEnabled && !document.hidden) {
        refreshCurrentView(true);
      }
    }, 5000);
  }

  // ---------------------------------------------------------------------------
  // Event Wiring
  // ---------------------------------------------------------------------------
  document.getElementById("btn-refresh").addEventListener("click", () => {
    refreshCurrentView(false);
    toast("Dashboard refreshed");
  });

  document.getElementById("live-toggle-btn").addEventListener("click", () => {
    state.liveEnabled = !state.liveEnabled;
    document.getElementById("live-dot").classList.toggle("paused", !state.liveEnabled);
    document.getElementById("live-label").textContent = state.liveEnabled ? "LIVE" : "PAUSED";
  });

  document.getElementById("btn-logout").addEventListener("click", async () => {
    await apiFetch("/api/auth/logout", { method: "POST", allowUnauthorized: true }).catch(() => {});
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    window.location.href = "/login";
  });

  // Logs filters
  ["logs-search", "logs-method", "logs-status", "logs-threat-only"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => {
      state.logsPage = 1;
      loadLogs();
    });
    document.getElementById(id).addEventListener("change", () => {
      state.logsPage = 1;
      loadLogs();
    });
  });
  document.getElementById("logs-prev").addEventListener("click", () => {
    if (state.logsPage > 1) {
      state.logsPage--;
      loadLogs();
    }
  });
  document.getElementById("logs-next").addEventListener("click", () => {
    if (state.logsPage * state.logsLimit < state.logsTotal) {
      state.logsPage++;
      loadLogs();
    }
  });

  // Alerts filters & simulation
  ["alerts-search", "alerts-severity", "alerts-status"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadAlerts());
    document.getElementById(id).addEventListener("change", () => loadAlerts());
  });
  document.getElementById("btn-open-simulate").addEventListener("click", () => {
    document.getElementById("simulate-modal").classList.remove("hidden");
  });
  document.getElementById("simulate-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await apiFetch("/api/alerts/simulate", {
      method: "POST",
      body: JSON.stringify({
        threat_type: document.getElementById("sim-type").value,
        severity: document.getElementById("sim-severity").value,
        ip_address: document.getElementById("sim-ip").value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) return toast(data.error || "Simulation failed", "error");
    toast(`Alert generated (${data.alert?.email_status || "logged"})`);
    document.getElementById("simulate-modal").classList.add("hidden");
    loadAlerts();
    loadOverview();
  });

  // Block IP form
  document.getElementById("block-ip-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = document.getElementById("blk-ip").value.trim();
    const reason = document.getElementById("blk-reason").value.trim();
    const type = document.getElementById("blk-type").value;
    const duration = Number(document.getElementById("blk-duration").value || 0);
    await blockIp(ip, reason, type, duration);
    e.target.reset();
    document.getElementById("blk-duration").value = 30;
  });

  // Login history filters
  ["logins-search", "logins-status"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadLogins());
    document.getElementById(id).addEventListener("change", () => loadLogins());
  });

  // Test Gmail SMTP button
  document.getElementById("btn-send-test-email").addEventListener("click", async () => {
    const btn = document.getElementById("btn-send-test-email");
    const box = document.getElementById("email-test-feedback");
    btn.disabled = true;
    btn.textContent = "Sending...";
    try {
      const res = await apiFetch("/api/admin/email-test", { method: "POST" });
      const data = await res.json();
      box.classList.remove("hidden");
      box.className = `alert-banner ${res.ok ? "success" : "error"}`;
      box.textContent = data.message || "Check SMTP configuration in .env.";
      toast(data.message, res.ok ? "ok" : "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Send Test Alert Email";
    }
  });

  // Exports
  document.getElementById("btn-dl-pdf").addEventListener("click", () => {
    downloadProtectedFile("/api/reports/export/pdf", "security_report.pdf");
  });
  document.getElementById("btn-logs-export").addEventListener("click", () => {
    downloadProtectedFile("/api/reports/export/csv?type=logs", "api_logs.csv");
  });
  document.getElementById("btn-logins-export").addEventListener("click", () => {
    downloadProtectedFile("/api/reports/export/csv?type=logins", "login_history.csv");
  });
  document.querySelectorAll("[data-csv]").forEach((btn) => {
    btn.addEventListener("click", () => {
      downloadProtectedFile(`/api/reports/export/csv?type=${btn.dataset.csv}`, `${btn.dataset.csv}.csv`);
    });
  });
  document.getElementById("btn-refresh-reports").addEventListener("click", loadReports);

  // Live API Tester
  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("tester-method").value = btn.dataset.method;
      document.getElementById("tester-url").value = btn.dataset.url;
      document.getElementById("tester-send-jwt").checked = btn.dataset.auth === "1";
      document.getElementById("tester-body").value = btn.dataset.body || "";
    });
  });

  document.getElementById("btn-tester-send").addEventListener("click", async () => {
    const method = document.getElementById("tester-method").value;
    const url = document.getElementById("tester-url").value.trim();
    const attachJwt = document.getElementById("tester-send-jwt").checked;
    const rawBody = document.getElementById("tester-body").value.trim();
    const out = document.getElementById("tester-output");
    const badge = document.getElementById("tester-status-badge");
    const meta = document.getElementById("tester-meta");

    const opts = { method, headers: {}, allowUnauthorized: true };
    if (attachJwt) opts.headers.Authorization = `Bearer ${state.token}`;
    if (method !== "GET" && method !== "DELETE" && rawBody) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = rawBody;
    }

    const start = performance.now();
    try {
      const res = await fetch(url, opts);
      const ms = (performance.now() - start).toFixed(1);
      const remaining = res.headers.get("X-RateLimit-Remaining") ?? "—";
      const limit = res.headers.get("X-RateLimit-Limit") ?? "—";
      let bodyText = "";
      try {
        bodyText = JSON.stringify(await res.json(), null, 2);
      } catch {
        bodyText = await res.text();
      }
      badge.className = `badge ${res.status < 300 ? "badge-success" : res.status < 500 ? "badge-high" : "badge-critical"}`;
      badge.textContent = `HTTP ${res.status}`;
      meta.innerHTML = `<span>Latency: <strong>${ms} ms</strong></span><span>Rate Limit Remaining: <strong>${remaining} / ${limit}</strong></span>`;
      out.textContent = bodyText;
      loadOverview(true);
    } catch (err) {
      badge.className = "badge badge-critical";
      badge.textContent = "Error";
      out.textContent = String(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------------
  (async () => {
    try {
      const res = await apiFetch("/api/auth/me");
      const data = await res.json();
      state.user = data.user;
      localStorage.setItem(USER_KEY, JSON.stringify(data.user));

      if (data.user.role !== "admin" && data.user.role !== "analyst") {
        toast("Dashboard requires admin or analyst role.", "error");
        window.location.href = "/login";
        return;
      }

      document.getElementById("sidebar-user-name").textContent = data.user.full_name;
      document.getElementById("sidebar-user-role").textContent = data.user.role;
      document.getElementById("user-avatar").textContent = (data.user.full_name || "A").charAt(0).toUpperCase();

      if (!isAdmin()) {
        document.getElementById("nav-users-btn").classList.add("hidden");
        document.getElementById("block-ip-card").classList.add("hidden");
        document.getElementById("btn-open-simulate").classList.add("hidden");
        document.getElementById("btn-send-test-email").classList.add("hidden");
      }

      await loadOverview();
      startPolling();
    } catch {
      // Redirect handled in apiFetch
    }
  })();
})();
