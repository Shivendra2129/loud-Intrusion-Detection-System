/* ═══════════════════════════════════════════════════════════
   Cloud IDS Dashboard — JavaScript
   ═══════════════════════════════════════════════════════════ */

// ── State ────────────────────────────────────────────────────
let API_URL = localStorage.getItem('ids-api-url') || '';
let allAlerts = [];
let currentFilter = '';

// ── Navigation ───────────────────────────────────────────────
document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        const page = btn.dataset.page;

        document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');

        document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
        document.getElementById('page-' + page).classList.add('active');
    });
});

// ── API Calls ────────────────────────────────────────────────
async function fetchApi(path) {
    if (!API_URL) return null;
    try {
        const res = await fetch(API_URL + path);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } catch (e) {
        console.warn('API error:', e.message);
        return null;
    }
}

async function refreshData() {
    const btn = document.getElementById('refresh-btn');
    btn.textContent = '⏳ Loading...';

    const [metricsData, alertsData] = await Promise.all([
        fetchApi('/metrics'),
        fetchApi('/alerts'),
    ]);

    if (metricsData) updateMetrics(metricsData);
    if (alertsData) {
        allAlerts = alertsData.alerts || [];
        renderAlerts(allAlerts, 'recent-alerts-body', 5);
        renderFullAlerts(allAlerts);
        updateCharts(metricsData, allAlerts);
    }

    btn.textContent = '🔄 Refresh';
}

// ── Update Stats Cards ──────────────────────────────────────
function updateMetrics(data) {
    const sev = data.severity_breakdown || {};
    document.getElementById('count-critical').textContent = sev.CRITICAL || 0;
    document.getElementById('count-high').textContent = sev.HIGH || 0;
    document.getElementById('count-medium').textContent = sev.MEDIUM || 0;
    document.getElementById('count-open').textContent = data.open_alerts || 0;
    document.getElementById('count-total').textContent = data.total_alerts || 0;
}

// ── Render Alerts Table ──────────────────────────────────────
function renderAlerts(alerts, tbodyId, limit) {
    const tbody = document.getElementById(tbodyId);
    const items = limit ? alerts.slice(0, limit) : alerts;

    if (items.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty">No alerts detected</td></tr>';
        return;
    }

    tbody.innerHTML = items.map(a => `
        <tr>
            <td><span class="badge ${a.severity.toLowerCase()}">${severityIcon(a.severity)} ${a.severity}</span></td>
            <td style="font-family:var(--mono);font-size:0.78rem;color:var(--text2)">${formatTime(a.timestamp)}</td>
            <td><span class="ip">${a.src_ip || '—'}</span></td>
            <td>${a.protocol || '—'}</td>
            <td>${a.service || '—'}</td>
            <td><span class="confidence ${parseFloat(a.probability)>0.8?'conf-high':'conf-med'}">${(parseFloat(a.probability)*100).toFixed(1)}%</span></td>
            <td><span class="tag ${a.status==='OPEN'?'open':'ack'}">${a.status==='OPEN'?'● Open':'✓ Acked'}</span></td>
        </tr>
    `).join('');
}

function renderFullAlerts(alerts) {
    const filtered = currentFilter ? alerts.filter(a => a.severity === currentFilter) : alerts;
    const tbody = document.getElementById('all-alerts-body');

    if (filtered.length === 0) {
        tbody.innerHTML = '<tr><td colspan="10" class="empty">No alerts matching filter</td></tr>';
        return;
    }

    tbody.innerHTML = filtered.map(a => `
        <tr>
            <td style="font-family:var(--mono);font-size:0.78rem">${a.alert_id}</td>
            <td><span class="badge ${a.severity.toLowerCase()}">${severityIcon(a.severity)} ${a.severity}</span></td>
            <td style="font-family:var(--mono);font-size:0.78rem;color:var(--text2)">${formatTime(a.timestamp)}</td>
            <td><span class="ip">${a.src_ip || '—'}</span></td>
            <td>${a.protocol || '—'}</td>
            <td>${a.service || '—'}</td>
            <td>${a.src_bytes || '—'} → ${a.dst_bytes || '—'}</td>
            <td><span class="confidence ${parseFloat(a.probability)>0.8?'conf-high':'conf-med'}">${(parseFloat(a.probability)*100).toFixed(1)}%</span></td>
            <td><span class="tag ${a.status==='OPEN'?'open':'ack'}">${a.status==='OPEN'?'● Open':'✓ Acked'}</span></td>
            <td><button class="ack-btn" onclick="ackAlert('${a.alert_id}')" ${a.status==='ACKNOWLEDGED'?'disabled':''}>${a.status==='ACKNOWLEDGED'?'Done':'Ack'}</button></td>
        </tr>
    `).join('');
}

// ── Filter Alerts ────────────────────────────────────────────
function filterAlerts(severity) {
    currentFilter = severity;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    if (severity) {
        document.getElementById('filter-' + severity.toLowerCase()).classList.add('active');
    } else {
        document.getElementById('filter-all').classList.add('active');
    }
    renderFullAlerts(allAlerts);
}

// ── Acknowledge Alert ────────────────────────────────────────
async function ackAlert(alertId) {
    await fetchApi(`/alerts/${alertId}/ack`);
    // Optimistic update
    allAlerts = allAlerts.map(a =>
        a.alert_id === alertId ? { ...a, status: 'ACKNOWLEDGED' } : a
    );
    renderAlerts(allAlerts, 'recent-alerts-body', 5);
    renderFullAlerts(allAlerts);
}

// ── Test Scanner ─────────────────────────────────────────────
const TEST_PAYLOADS = {
    normal: {
        features: {
            duration: 0, src_bytes: 215, dst_bytes: 45076, land: 0,
            wrong_fragment: 0, urgent: 0, hot: 0, num_failed_logins: 0,
            logged_in: 1, count: 1, srv_count: 1, serror_rate: 0,
            srv_serror_rate: 0, rerror_rate: 0, same_srv_rate: 1,
            diff_srv_rate: 0, dst_host_count: 25, dst_host_srv_count: 25,
            dst_host_same_srv_rate: 1, dst_host_diff_srv_rate: 0,
            dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
            src_ip: '10.0.1.5', dst_ip: '10.0.2.20',
            protocol_type: 'tcp', service: 'http', flag: 'SF',
        },
    },
    probe: {
        features: {
            duration: 0, src_bytes: 0, dst_bytes: 0, land: 0,
            wrong_fragment: 0, urgent: 0, hot: 0, num_failed_logins: 0,
            logged_in: 0, count: 511, srv_count: 1, serror_rate: 0.99,
            srv_serror_rate: 0.99, rerror_rate: 0, same_srv_rate: 0.01,
            diff_srv_rate: 0.06, dst_host_count: 255, dst_host_srv_count: 1,
            dst_host_same_srv_rate: 0, dst_host_diff_srv_rate: 0.06,
            dst_host_serror_rate: 1, dst_host_srv_serror_rate: 1,
            src_ip: '198.51.100.23', dst_ip: '10.0.1.45',
            protocol_type: 'tcp', service: 'private', flag: 'S0',
        },
    },
    dos: {
        features: {
            duration: 0, src_bytes: 0, dst_bytes: 0, land: 0,
            wrong_fragment: 0, urgent: 0, hot: 0, num_failed_logins: 0,
            logged_in: 0, count: 510, srv_count: 510, serror_rate: 1,
            srv_serror_rate: 1, rerror_rate: 0, same_srv_rate: 1,
            diff_srv_rate: 0, dst_host_count: 255, dst_host_srv_count: 255,
            dst_host_same_srv_rate: 1, dst_host_diff_srv_rate: 0,
            dst_host_serror_rate: 1, dst_host_srv_serror_rate: 1,
            src_ip: '203.0.113.88', dst_ip: '10.0.1.3',
            protocol_type: 'tcp', service: 'http', flag: 'S0',
        },
    },
    r2l: {
        features: {
            duration: 1, src_bytes: 294, dst_bytes: 0, land: 0,
            wrong_fragment: 0, urgent: 0, hot: 0, num_failed_logins: 4,
            logged_in: 0, count: 6, srv_count: 6, serror_rate: 0,
            srv_serror_rate: 0, rerror_rate: 1, same_srv_rate: 1,
            diff_srv_rate: 0, dst_host_count: 255, dst_host_srv_count: 10,
            dst_host_same_srv_rate: 0.04, dst_host_diff_srv_rate: 0.06,
            dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
            src_ip: '192.0.2.100', dst_ip: '10.0.1.8',
            protocol_type: 'tcp', service: 'ssh', flag: 'REJ',
        },
    },
};

async function sendTestTraffic(type) {
    if (!API_URL) {
        alert('⚠️ Set your API URL first in the API Configuration section below.');
        return;
    }

    const payload = TEST_PAYLOADS[type];
    const resultDiv = document.getElementById('test-result');
    const resultPre = document.getElementById('test-result-json');

    resultDiv.style.display = 'block';
    resultPre.textContent = '⏳ Sending request...';

    try {
        const res = await fetch(API_URL + '/predict', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        const data = await res.json();

        const emoji = data.is_threat ? '🚨' : '✅';
        resultPre.textContent = `${emoji} Prediction: ${data.prediction}\n` +
            `   Probability: ${(data.probability * 100).toFixed(1)}%\n` +
            `   Severity:    ${data.severity || 'NONE'}\n` +
            (data.alert_id ? `   Alert ID:    ${data.alert_id}\n` : '') +
            `\n${JSON.stringify(data, null, 2)}`;

        resultPre.style.color = data.is_threat ? '#ef4444' : '#10b981';

        // Auto-refresh data
        setTimeout(refreshData, 1000);

    } catch (e) {
        resultPre.textContent = `❌ Error: ${e.message}\n\nMake sure your API URL is correct and the Lambda is deployed.`;
        resultPre.style.color = '#ef4444';
    }
}

// ── Charts ───────────────────────────────────────────────────
let severityChart = null;
let timelineChart = null;

function initCharts() {
    const sevCtx = document.getElementById('severity-chart').getContext('2d');
    severityChart = new Chart(sevCtx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium'],
            datasets: [{
                data: [0, 0, 0],
                backgroundColor: ['#ef4444', '#f97316', '#f59e0b'],
                borderColor: ['#dc2626', '#ea580c', '#d97706'],
                borderWidth: 2, hoverOffset: 8,
            }],
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            cutout: '62%',
            plugins: {
                legend: { position: 'bottom', labels: { color: '#94a3b8', padding: 12, usePointStyle: true } },
            },
        },
    });

    const tlCtx = document.getElementById('timeline-chart').getContext('2d');
    timelineChart = new Chart(tlCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Threats',
                data: [],
                borderColor: '#ef4444',
                backgroundColor: 'rgba(239,68,68,0.1)',
                tension: 0.4, fill: true,
                pointRadius: 4, pointHoverRadius: 7,
            }],
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            plugins: { legend: { labels: { color: '#94a3b8' } } },
            scales: {
                x: { grid: { color: 'rgba(148,163,184,0.06)' }, ticks: { color: '#64748b' } },
                y: { beginAtZero: true, grid: { color: 'rgba(148,163,184,0.06)' }, ticks: { color: '#64748b', stepSize: 1 } },
            },
        },
    });
}

function updateCharts(metrics, alerts) {
    if (metrics && severityChart) {
        const sev = metrics.severity_breakdown || {};
        severityChart.data.datasets[0].data = [sev.CRITICAL || 0, sev.HIGH || 0, sev.MEDIUM || 0];
        severityChart.update();
    }

    if (alerts && timelineChart) {
        // Group alerts by hour
        const hourCounts = {};
        alerts.forEach(a => {
            const h = (a.timestamp || '').slice(11, 13) || '??';
            hourCounts[h] = (hourCounts[h] || 0) + 1;
        });
        const sorted = Object.entries(hourCounts).sort((a, b) => a[0].localeCompare(b[0]));
        timelineChart.data.labels = sorted.map(([h]) => h + ':00');
        timelineChart.data.datasets[0].data = sorted.map(([, c]) => c);
        timelineChart.update();
    }
}

// ── Helpers ──────────────────────────────────────────────────
function severityIcon(sev) {
    return { CRITICAL: '🔴', HIGH: '🟠', MEDIUM: '🟡' }[sev] || '⚪';
}

function formatTime(ts) {
    if (!ts) return '—';
    try { return new Date(ts).toLocaleTimeString(); } catch { return ts; }
}

function saveApiUrl() {
    const url = document.getElementById('api-url-input').value.trim().replace(/\/$/, '');
    API_URL = url;
    localStorage.setItem('ids-api-url', url);
    alert('✅ API URL saved! Click Refresh on the Overview page.');
}

// ── Init ─────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    initCharts();

    if (API_URL) {
        document.getElementById('api-url-input').value = API_URL;
        refreshData();
    }
});
