/* MiniSIEM Console — Client-Side Application */

(function () {
    "use strict";

    // State
    let currentSeverity = "DEFAULT";
    let currentFilter = "";
    let pageToken = undefined;
    let pageHistory = [];
    let isLoading = false;

    // DOM refs
    const logsBody = document.getElementById("logs-body");
    const severitySelect = document.getElementById("severity-select");
    const searchInput = document.getElementById("search-input");
    const searchForm = document.getElementById("search-form");
    const btnRefresh = document.getElementById("btn-refresh");
    const btnPrev = document.getElementById("btn-prev");
    const btnNext = document.getElementById("btn-next");
    const paginationInfo = document.getElementById("pagination-info");
    const healthIndicator = document.getElementById("health-indicator");

    // ========================================================================
    // API
    // ========================================================================

    async function fetchLogs() {
        const params = new URLSearchParams();
        if (currentSeverity !== "DEFAULT") params.append("severity", currentSeverity);
        if (currentFilter) params.append("filter", currentFilter);
        if (pageToken) params.append("page", pageToken);

        const res = await fetch(`/api/logs?${params.toString()}`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
    }

    async function fetchHealth() {
        try {
            const res = await fetch("/api/health");
            const data = await res.json();
            const el = healthIndicator;
            const textEl = el.querySelector(".health-text");
            if (data.status === "connected") {
                el.className = "health connected";
                textEl.textContent = "Connected";
            } else {
                el.className = "health disconnected";
                textEl.textContent = "Disconnected";
            }
        } catch {
            healthIndicator.className = "health disconnected";
            healthIndicator.querySelector(".health-text").textContent = "Offline";
        }
    }

    // ========================================================================
    // Rendering
    // ========================================================================

    function formatTime(ts) {
        try {
            const d = new Date(ts);
            const mo = d.toLocaleString("en-US", { month: "short" });
            const dd = String(d.getDate()).padStart(2, "0");
            const hh = String(d.getHours()).padStart(2, "0");
            const mm = String(d.getMinutes()).padStart(2, "0");
            const ss = String(d.getSeconds()).padStart(2, "0");
            return `${mo} ${dd} ${hh}:${mm}:${ss}`;
        } catch { return ts; }
    }

    function sevClass(sev) {
        return "sev-" + (sev || "DEFAULT").toLowerCase();
    }

    function escapeHtml(str) {
        const div = document.createElement("div");
        div.textContent = str;
        return div.innerHTML;
    }

    function getSummary(entry) {
        if (entry.textPayload) return entry.textPayload;
        const jp = entry.jsonPayload;
        if (!jp) return "No content";
        if (jp.message) return jp.message;
        if (jp.msg) return jp.msg;
        if (jp.attackType) return "Attack: " + jp.attackType;
        return JSON.stringify(jp).substring(0, 120);
    }

    function renderRow(entry) {
        const jp = entry.jsonPayload || {};
        const eventType = jp.event || jp.eventType || "-";
        const ip = jp.ipAddress || jp.ip || "-";
        const userId = jp.userId || null;
        const isBlocked = jp.blocked === true;
        const summary = getSummary(entry);

        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td class="cell-time">${escapeHtml(formatTime(entry.timestamp))}</td>
            <td>
                <span class="severity-badge ${sevClass(entry.severity)}">
                    <span class="sev-dot"></span>
                    ${escapeHtml(entry.severity)}
                </span>
            </td>
            <td class="cell-event" title="${escapeHtml(eventType)}">${escapeHtml(eventType)}</td>
            <td class="cell-ip">${escapeHtml(ip)}</td>
            <td class="cell-details">
                ${userId ? `<div class="user-tag">User: <span class="user-id">${escapeHtml(userId)}</span></div>` : ""}
                <div class="summary">
                    ${isBlocked ? '<span class="blocked-tag">BLOCKED</span>' : ""}
                    ${escapeHtml(summary)}
                </div>
            </td>
        `;

        // Toggle expanded row on click
        let expanded = false;
        let expandedRow = null;

        tr.addEventListener("click", () => {
            if (expanded && expandedRow) {
                expandedRow.remove();
                expandedRow = null;
                expanded = false;
            } else {
                expandedRow = document.createElement("tr");
                expandedRow.className = "expanded-row";
                expandedRow.innerHTML = `
                    <td colspan="5">
                        <div class="json-viewer">
                            <pre>${escapeHtml(JSON.stringify(entry, null, 2))}</pre>
                        </div>
                    </td>
                `;
                tr.after(expandedRow);
                expanded = true;
            }
        });

        return tr;
    }

    function renderEmpty() {
        logsBody.innerHTML = `
            <tr>
                <td colspan="5">
                    <div class="empty-state">
                        <p>No events found matching your criteria.</p>
                    </div>
                </td>
            </tr>
        `;
    }

    function renderLoading() {
        logsBody.innerHTML = `
            <tr class="loading-row">
                <td colspan="5">
                    <div class="loading-spinner">
                        <svg class="spinner" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <path d="M21 12a9 9 0 1 1-6.219-8.56"/>
                        </svg>
                        Loading events...
                    </div>
                </td>
            </tr>
        `;
    }

    function renderError(msg) {
        logsBody.innerHTML = `
            <tr>
                <td colspan="5">
                    <div class="error-state">
                        <p>Warning: ${escapeHtml(msg)}</p>
                    </div>
                </td>
            </tr>
        `;
    }

    // ========================================================================
    // Data Loading
    // ========================================================================

    async function loadLogs() {
        if (isLoading) return;
        isLoading = true;

        renderLoading();
        const spinIcon = btnRefresh.querySelector(".spin-target");
        spinIcon.classList.add("spinning");

        try {
            const data = await fetchLogs();

            logsBody.innerHTML = "";

            if (!data.entries || data.entries.length === 0) {
                renderEmpty();
            } else {
                data.entries.forEach((entry) => {
                    logsBody.appendChild(renderRow(entry));
                });
            }

            // Pagination
            paginationInfo.textContent = `Showing ${data.entries?.length || 0} entries`;
            btnPrev.disabled = pageHistory.length === 0;
            btnNext.disabled = !data.nextPageToken;

            // Store next token
            btnNext._nextToken = data.nextPageToken;
        } catch (err) {
            renderError("Failed to load logs: " + err.message);
        } finally {
            isLoading = false;
            spinIcon.classList.remove("spinning");
        }
    }

    // ========================================================================
    // Event Handlers
    // ========================================================================

    severitySelect.addEventListener("change", () => {
        currentSeverity = severitySelect.value;
        pageToken = undefined;
        pageHistory = [];
        loadLogs();
    });

    searchForm.addEventListener("submit", (e) => {
        e.preventDefault();
        currentFilter = searchInput.value.trim();
        pageToken = undefined;
        pageHistory = [];
        loadLogs();
    });

    btnRefresh.addEventListener("click", () => loadLogs());

    btnNext.addEventListener("click", () => {
        if (btnNext._nextToken) {
            pageHistory.push(pageToken || "");
            pageToken = btnNext._nextToken;
            loadLogs();
        }
    });

    btnPrev.addEventListener("click", () => {
        const prev = pageHistory.pop();
        pageToken = prev === "" ? undefined : prev;
        loadLogs();
    });

    // ========================================================================
    // Init
    // ========================================================================

    fetchHealth();
    loadLogs();

    // Auto-refresh health every 30s
    setInterval(fetchHealth, 30000);
})();
