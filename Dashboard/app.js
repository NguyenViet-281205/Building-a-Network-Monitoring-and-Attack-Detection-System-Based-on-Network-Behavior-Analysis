/**
 * IDS Dashboard — Real-time Alert Visualization
 * Handles WebSocket connection, REST API calls, charts, and DOM updates.
 */

// ─── Configuration ──────────────────────────────────────
const CONFIG = {
    API_BASE: window.location.origin,
    WS_URL: `ws://${window.location.host}/ws/alerts`,
    RECONNECT_INTERVAL: 3000,
    STATS_REFRESH_INTERVAL: 15000,
    TABLE_PAGE_SIZE: 20,
    MAX_FEED_ITEMS: 100,
};

// ─── State ──────────────────────────────────────────────
const state = {
    ws: null,
    wsConnected: false,
    reconnectTimer: null,
    feedAlerts: [],
    tableData: { alerts: [], total: 0, limit: CONFIG.TABLE_PAGE_SIZE, offset: 0 },
    currentPage: 0,
    currentFilter: { type: null, severity: null, status: null, search: '' },
    charts: { donut: null, timeline: null },
    stats: {},
};

// ─── DOM Ready ──────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    initWebSocket();
    loadStats();
    loadTableData();
    loadTimeline();
    setupEventListeners();

    // Periodic refresh
    setInterval(loadStats, CONFIG.STATS_REFRESH_INTERVAL);
    setInterval(loadTimeline, 30000);
});

// ═══════════════════════════════════════════════════════════
// WebSocket
// ═══════════════════════════════════════════════════════════

function initWebSocket() {
    if (state.ws && state.ws.readyState <= 1) return;

    try {
        state.ws = new WebSocket(CONFIG.WS_URL);

        state.ws.onopen = () => {
            state.wsConnected = true;
            updateWsIndicator(true);
            showToast('Connected to IDS', 'success');
            if (state.reconnectTimer) {
                clearInterval(state.reconnectTimer);
                state.reconnectTimer = null;
            }
        };

        state.ws.onmessage = (event) => {
            try {
                const msg = JSON.parse(event.data);
                handleWsMessage(msg);
            } catch (e) {
                console.error('WS message parse error:', e);
            }
        };

        state.ws.onclose = () => {
            state.wsConnected = false;
            updateWsIndicator(false);
            scheduleReconnect();
        };

        state.ws.onerror = () => {
            state.wsConnected = false;
            updateWsIndicator(false);
        };
    } catch (e) {
        console.error('WebSocket init error:', e);
        scheduleReconnect();
    }
}

function scheduleReconnect() {
    if (state.reconnectTimer) return;
    state.reconnectTimer = setInterval(() => {
        console.log('Reconnecting WebSocket...');
        initWebSocket();
    }, CONFIG.RECONNECT_INTERVAL);
}

function handleWsMessage(msg) {
    switch (msg.type) {
        case 'new_alert':
            onNewAlert(msg.data);
            break;
        case 'initial_alerts':
            onInitialAlerts(msg.data);
            break;
        case 'pong':
            break;
    }
}

function onNewAlert(alert) {
    // Add to feed
    state.feedAlerts.unshift(alert);
    if (state.feedAlerts.length > CONFIG.MAX_FEED_ITEMS) {
        state.feedAlerts.pop();
    }
    renderAlertFeed();

    // Refresh stats & table
    loadStats();
    loadTableData();
    loadTimeline();
}

function onInitialAlerts(alerts) {
    state.feedAlerts = alerts;
    renderAlertFeed();
}

function updateWsIndicator(connected) {
    const dot = document.getElementById('ws-dot');
    const text = document.getElementById('ws-text');
    if (dot) dot.className = `ws-dot ${connected ? 'connected' : ''}`;
    if (text) text.textContent = connected ? 'Live' : 'Disconnected';
}

// ═══════════════════════════════════════════════════════════
// REST API
// ═══════════════════════════════════════════════════════════

async function apiFetch(path, options = {}) {
    try {
        const res = await fetch(`${CONFIG.API_BASE}${path}`, options);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } catch (e) {
        console.error(`API error (${path}):`, e);
        return null;
    }
}

async function loadStats() {
    const [summary, system] = await Promise.all([
        apiFetch('/api/stats/summary'),
        apiFetch('/api/system/status'),
    ]);

    if (summary) {
        state.stats = summary;
        renderStats(summary);
        renderDonutChart(summary.by_type || {});
    }

    if (system) {
        renderSystemStatus(system);
    }
}

async function loadTableData() {
    const params = new URLSearchParams();
    params.set('limit', CONFIG.TABLE_PAGE_SIZE);
    params.set('offset', state.currentPage * CONFIG.TABLE_PAGE_SIZE);

    if (state.currentFilter.type) params.set('alert_type', state.currentFilter.type);
    if (state.currentFilter.severity !== null && state.currentFilter.severity !== undefined)
        params.set('severity', state.currentFilter.severity);
    if (state.currentFilter.status !== null && state.currentFilter.status !== undefined)
        params.set('status', state.currentFilter.status);
    if (state.currentFilter.search) params.set('search', state.currentFilter.search);

    const data = await apiFetch(`/api/alerts?${params}`);
    if (data) {
        state.tableData = data;
        renderTable(data);
        renderPagination(data);
    }
}

async function loadTimeline() {
    const data = await apiFetch('/api/stats/timeline?hours=24&bucket_minutes=10');
    if (data) {
        renderTimelineChart(data);
    }
}

async function updateAlertStatus(alertId, status) {
    const result = await apiFetch(`/api/alerts/${alertId}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status }),
    });
    if (result) {
        showToast(`Alert ${status === 1 ? 'acknowledged' : 'resolved'}`, 'success');
        loadTableData();
        loadStats();
    }
}

// ═══════════════════════════════════════════════════════════
// Rendering
// ═══════════════════════════════════════════════════════════

function renderStats(stats) {
    const el = (id, val) => {
        const e = document.getElementById(id);
        if (e) e.textContent = val;
    };

    el('stat-total', formatNumber(stats.total || 0));
    el('stat-critical', formatNumber(stats.critical_new || 0));
    el('stat-active', formatNumber((stats.by_status || {})[0] || 0));
    el('stat-hourly', formatNumber(stats.last_hour || 0));
}

function renderSystemStatus(system) {
    const statusEl = document.getElementById('system-status');
    const uptimeEl = document.getElementById('uptime-text');

    if (statusEl) {
        statusEl.className = `system-status ${system.status === 'running' ? '' : 'offline'}`;
        statusEl.querySelector('.status-text').textContent =
            system.status === 'running' ? 'IDS Active' : 'IDS Offline';
    }
    if (uptimeEl) {
        uptimeEl.textContent = system.uptime_human || '—';
    }
}

function renderAlertFeed() {
    const container = document.getElementById('alert-feed');
    if (!container) return;

    if (state.feedAlerts.length === 0) {
        container.innerHTML = `
            <div class="alert-feed-empty">
                <div class="icon">🛡️</div>
                <p>No alerts yet. System is monitoring...</p>
            </div>
        `;
        return;
    }

    container.innerHTML = state.feedAlerts.map((alert, i) => `
        <div class="alert-item ${i === 0 ? 'new' : ''}" data-id="${alert.id}">
            <div class="alert-severity-bar ${alert.severity_name}"></div>
            <div class="alert-content">
                <div class="alert-top">
                    <div class="alert-type">
                        ${getSeverityIcon(alert.severity_name)}
                        ${alert.alert_type}
                        <span class="severity-badge ${alert.severity_name}">${alert.severity_name}</span>
                    </div>
                    <span class="alert-time">${formatTime(alert.timestamp)}</span>
                </div>
                <div class="alert-detail">
                    <span><code>${alert.src_ip || '—'}</code> → <code>${alert.dst_ip || '—'}:${alert.dst_port || '—'}</code></span>
                    <span class="alert-confidence">conf: ${(alert.confidence * 100).toFixed(1)}%</span>
                </div>
            </div>
        </div>
    `).join('');
}

function renderTable(data) {
    const tbody = document.getElementById('alerts-tbody');
    if (!tbody) return;

    if (data.alerts.length === 0) {
        tbody.innerHTML = `
            <tr><td colspan="8" style="text-align:center; padding:40px; color:var(--text-muted);">
                No alerts match the current filters
            </td></tr>
        `;
        return;
    }

    tbody.innerHTML = data.alerts.map(alert => `
        <tr>
            <td><span class="severity-badge ${alert.severity_name}">${alert.severity_name}</span></td>
            <td class="mono">${formatTime(alert.timestamp)}</td>
            <td><strong>${alert.alert_type}</strong></td>
            <td class="mono">${alert.src_ip || '—'}</td>
            <td class="mono">${alert.dst_ip || '—'}:${alert.dst_port || '—'}</td>
            <td class="mono">${(alert.confidence * 100).toFixed(1)}%</td>
            <td><span class="status-badge ${alert.status_name}">${alert.status_name}</span></td>
            <td>
                ${alert.status === 0 ? `
                    <button class="action-btn acknowledge" onclick="updateAlertStatus('${alert.id}', 1)" title="Acknowledge">✓</button>
                ` : ''}
                ${alert.status !== 2 ? `
                    <button class="action-btn resolve" onclick="updateAlertStatus('${alert.id}', 2)" title="Resolve">✕</button>
                ` : ''}
            </td>
        </tr>
    `).join('');
}

function renderPagination(data) {
    const totalPages = Math.ceil(data.total / data.limit);
    const infoEl = document.getElementById('pagination-info');
    const controlsEl = document.getElementById('pagination-controls');

    if (infoEl) {
        const from = data.offset + 1;
        const to = Math.min(data.offset + data.limit, data.total);
        infoEl.textContent = data.total > 0
            ? `Showing ${from}–${to} of ${data.total}`
            : 'No results';
    }

    if (controlsEl) {
        let html = `
            <button class="page-btn" onclick="changePage(0)" ${state.currentPage === 0 ? 'disabled' : ''}>«</button>
            <button class="page-btn" onclick="changePage(${state.currentPage - 1})" ${state.currentPage === 0 ? 'disabled' : ''}>‹</button>
        `;

        // Show at most 5 page buttons
        const startPage = Math.max(0, state.currentPage - 2);
        const endPage = Math.min(totalPages - 1, startPage + 4);

        for (let i = startPage; i <= endPage; i++) {
            html += `<button class="page-btn ${i === state.currentPage ? 'active' : ''}" onclick="changePage(${i})">${i + 1}</button>`;
        }

        html += `
            <button class="page-btn" onclick="changePage(${state.currentPage + 1})" ${state.currentPage >= totalPages - 1 ? 'disabled' : ''}>›</button>
            <button class="page-btn" onclick="changePage(${totalPages - 1})" ${state.currentPage >= totalPages - 1 ? 'disabled' : ''}>»</button>
        `;

        controlsEl.innerHTML = html;
    }
}

// ═══════════════════════════════════════════════════════════
// Charts (Chart.js)
// ═══════════════════════════════════════════════════════════

const CHART_COLORS = {
    SynFlood: '#ef4444',
    UdpFlood: '#f97316',
    SynScan: '#eab308',
    UdpScan: '#a855f7',
    FullScan: '#3b82f6',
    BruteForce: '#ec4899',
    Suspicious: '#64748b',
    Benign: '#22c55e',
};

function renderDonutChart(byType) {
    const canvas = document.getElementById('chart-donut');
    if (!canvas) return;

    const labels = Object.keys(byType);
    const values = Object.values(byType);
    const colors = labels.map(l => CHART_COLORS[l] || '#64748b');

    if (state.charts.donut) {
        state.charts.donut.data.labels = labels;
        state.charts.donut.data.datasets[0].data = values;
        state.charts.donut.data.datasets[0].backgroundColor = colors;
        state.charts.donut.update('none');
        return;
    }

    if (typeof Chart === 'undefined') return;

    state.charts.donut = new Chart(canvas, {
        type: 'doughnut',
        data: {
            labels,
            datasets: [{
                data: values,
                backgroundColor: colors,
                borderWidth: 0,
                hoverOffset: 6,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8',
                        font: { family: 'Inter', size: 11 },
                        padding: 12,
                        usePointStyle: true,
                        pointStyleWidth: 8,
                    },
                },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(255,255,255,0.1)',
                    borderWidth: 1,
                    titleFont: { family: 'Inter', weight: '600' },
                    bodyFont: { family: 'JetBrains Mono', size: 12 },
                    padding: 12,
                    cornerRadius: 8,
                },
            },
        },
    });
}

function renderTimelineChart(data) {
    const canvas = document.getElementById('chart-timeline');
    if (!canvas || typeof Chart === 'undefined') return;

    const labels = data.map(d => {
        const date = new Date(d.time * 1000);
        return date.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
    });
    const counts = data.map(d => d.count);

    if (state.charts.timeline) {
        state.charts.timeline.data.labels = labels;
        state.charts.timeline.data.datasets[0].data = counts;
        state.charts.timeline.update('none');
        return;
    }

    const gradient = canvas.getContext('2d').createLinearGradient(0, 0, 0, 200);
    gradient.addColorStop(0, 'rgba(59, 130, 246, 0.25)');
    gradient.addColorStop(1, 'rgba(59, 130, 246, 0)');

    state.charts.timeline = new Chart(canvas, {
        type: 'line',
        data: {
            labels,
            datasets: [{
                label: 'Alerts',
                data: counts,
                borderColor: '#3b82f6',
                backgroundColor: gradient,
                borderWidth: 2,
                fill: true,
                tension: 0.4,
                pointRadius: 0,
                pointHoverRadius: 5,
                pointHoverBackgroundColor: '#3b82f6',
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { intersect: false, mode: 'index' },
            scales: {
                x: {
                    grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
                    ticks: {
                        color: '#64748b',
                        font: { family: 'JetBrains Mono', size: 10 },
                        maxRotation: 0,
                        maxTicksLimit: 8,
                    },
                },
                y: {
                    beginAtZero: true,
                    grid: { color: 'rgba(255,255,255,0.04)', drawBorder: false },
                    ticks: {
                        color: '#64748b',
                        font: { family: 'JetBrains Mono', size: 10 },
                        precision: 0,
                    },
                },
            },
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: 'rgba(17, 24, 39, 0.95)',
                    borderColor: 'rgba(255,255,255,0.1)',
                    borderWidth: 1,
                    titleFont: { family: 'Inter', weight: '600' },
                    bodyFont: { family: 'JetBrains Mono', size: 12 },
                    padding: 12,
                    cornerRadius: 8,
                },
            },
        },
    });
}

// ═══════════════════════════════════════════════════════════
// Event Listeners
// ═══════════════════════════════════════════════════════════

function setupEventListeners() {
    // Search
    const searchInput = document.getElementById('search-input');
    if (searchInput) {
        let debounceTimer;
        searchInput.addEventListener('input', (e) => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => {
                state.currentFilter.search = e.target.value;
                state.currentPage = 0;
                loadTableData();
            }, 400);
        });
    }

    // Filter buttons
    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const filterType = e.target.dataset.filterType;
            const filterValue = e.target.dataset.filterValue;

            // Toggle active
            if (filterType === 'severity') {
                document.querySelectorAll('.filter-btn[data-filter-type="severity"]').forEach(b => b.classList.remove('active'));
                if (state.currentFilter.severity === (filterValue === '' ? null : parseInt(filterValue))) {
                    state.currentFilter.severity = null;
                } else {
                    state.currentFilter.severity = filterValue === '' ? null : parseInt(filterValue);
                    e.target.classList.add('active');
                }
            } else if (filterType === 'status') {
                document.querySelectorAll('.filter-btn[data-filter-type="status"]').forEach(b => b.classList.remove('active'));
                if (state.currentFilter.status === (filterValue === '' ? null : parseInt(filterValue))) {
                    state.currentFilter.status = null;
                } else {
                    state.currentFilter.status = filterValue === '' ? null : parseInt(filterValue);
                    e.target.classList.add('active');
                }
            }

            state.currentPage = 0;
            loadTableData();
        });
    });
}

function changePage(page) {
    if (page < 0) return;
    state.currentPage = page;
    loadTableData();
}

// ═══════════════════════════════════════════════════════════
// Utilities
// ═══════════════════════════════════════════════════════════

function formatTime(timestamp) {
    const date = new Date(timestamp * 1000);
    return date.toLocaleTimeString('vi-VN', {
        hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
}

function formatNumber(n) {
    if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
    if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
    return String(n);
}

function getSeverityIcon(severity) {
    const icons = {
        CRITICAL: '🔴',
        HIGH: '🟠',
        MEDIUM: '🟡',
        LOW: '🟢',
    };
    return icons[severity] || '⚪';
}

function showToast(message, type = 'info') {
    const toast = document.getElementById('toast');
    if (!toast) return;

    toast.className = `toast ${type} show`;
    toast.querySelector('.toast-text').textContent = message;

    setTimeout(() => {
        toast.classList.remove('show');
    }, 3000);
}
