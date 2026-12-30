
/* =====================================================
   CODE HUNTER PHANTOM
   FRONTEND APPLICATION v1.4
===================================================== */

/* ================================
   API AND HELPERS
================================ */

async function api(path, options = {}) {
    const response = await fetch(path, options);

    if (!response.ok) {
        throw new Error(await response.text());
    }

    return response.json();
}

function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, char => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[char]));
}

function setText(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value;
    }
}

/* ================================
   DASHBOARD ELEMENTS
================================ */

const total = document.getElementById('total');
const high = document.getElementById('high');
const hp = document.getElementById('hp');
const honey = document.getElementById('honey');

const events = document.getElementById('events');
const tokens = document.getElementById('tokens');

const result = document.getElementById('result');
const analysis = document.getElementById('analysis');

/* ================================
   GLOBAL STATE
================================ */

let liveSocket = null;
let reconnectTimer = null;
let heartbeatTimer = null;
let threatRefreshTimer = null;

let knownEventIds = new Set();

const MAX_EVENTS = 80;
const MAX_KNOWN_IDS = 300;

/* ================================
   EVENT MANAGEMENT
================================ */

function rememberEvent(id) {
    if (id == null || knownEventIds.has(id)) {
        return false;
    }

    knownEventIds.add(id);

    if (knownEventIds.size > MAX_KNOWN_IDS) {
        const oldest = knownEventIds.values().next().value;
        knownEventIds.delete(oldest);
    }

    return true;
}

function renderEvent(event) {
    return `
        <tr>
            <td>${esc(event.created_at)}</td>
            <td>${esc(event.event_type)}</td>
            <td>${esc(event.source_ip || '')}</td>
            <td class="sev-${esc(event.severity)}">
                ${esc(event.severity)}
            </td>
            <td>${esc(event.summary)}</td>
        </tr>
    `;
}

/* =====================================================
   INTERACTIVE THREAT MAP
===================================================== */

const threatMapState = {
    map: null,
    markers: new Map(),
    geoCache: new Map(),
    queued: new Set(),
    queue: [],
    processing: false,
    localIPs: new Set(),
    remoteIPs: new Set(),
    maxLookups: 30
};

/* ================================
   IP VALIDATION
================================ */

function isPublicIP(ip) {
    if (!ip || typeof ip !== 'string') {
        return false;
    }

    const value = ip.trim().toLowerCase();
    const parts = value.split('.');

    // IPv4 validation
    if (
        parts.length === 4 &&
        parts.every(part =>
            /^\d+$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255
        )
    ) {
        const [a, b, c] = parts.map(Number);

        if (
            a === 0 ||
            a === 10 ||
            a === 127 ||
            a >= 224 ||
            (a === 100 && b >= 64 && b <= 127) ||
            (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) ||
            (a === 192 && b === 168) ||
            (a === 192 && b === 0) ||
            (a === 198 && (b === 18 || b === 19)) ||
            (a === 198 && b === 51 && c === 100) ||
            (a === 203 && b === 0 && c === 113)
        ) {
            return false;
        }

        return true;
    }

    // IPv6 validation and local range checks
    if (value.includes(':')) {
        if (value === '::' || value === '::1') {
            return false;
        }

        if (
            /^(fc|fd|fe[89ab])/i.test(value) ||
            value.startsWith('ff')
        ) {
            return false;
        }

        if (value.startsWith('::ffff:')) {
            const mapped = value.slice(7);

            if (mapped.includes('.')) {
                return isPublicIP(mapped);
            }

            return false;
        }

        return true;
    }

    return false;
}

/* ================================
   MAP COUNTERS
================================ */

function mapSetText(id, value) {
    setText(id, value);
}

function updateThreatMapCounters() {
    mapSetText(
        'map-ip-count',
        threatMapState.localIPs.size +
        threatMapState.remoteIPs.size
    );

    mapSetText(
        'map-local-count',
        threatMapState.localIPs.size
    );

    mapSetText(
        'map-remote-count',
        threatMapState.remoteIPs.size
    );
}

/* ================================
   MAP ACTIVITY
================================ */

function addMapActivity(event, label) {
    const activity = document.getElementById('map-activity');

    if (!activity) {
        return;
    }

    const row = document.createElement('div');
    row.className = 'map-activity-item';

    const left = document.createElement('span');

    left.textContent =
        `${event.source_ip || 'Unknown IP'} · ${event.event_type || 'event'}`;

    const right = document.createElement('small');
    right.textContent = label;

    row.append(left, right);

    activity.prepend(row);

    while (activity.children.length > 8) {
        activity.lastElementChild.remove();
    }
}

/* ================================
   MAP MARKERS
================================ */

function addThreatMarker(ip, location, event) {
    if (
        !threatMapState.map ||
        !location ||
        !Number.isFinite(location.latitude) ||
        !Number.isFinite(location.longitude)
    ) {
        return;
    }

    const severity =
        String(event.severity || 'low').toLowerCase();

    const color =
        severity === 'critical' || severity === 'high'
            ? '#ff405d'
            : severity === 'medium'
                ? '#ffc857'
                : '#00ffae';

    const title = [
        location.city,
        location.region,
        location.country
    ].filter(Boolean).join(', ') ||
        location.country ||
        'Approximate IP location';

    const popup = `
        <strong>${esc(ip)}</strong><br>
        ${esc(title)}<br>
        Event: ${esc(event.event_type || 'security event')}<br>
        Severity: ${esc(severity.toUpperCase())}<br>
        <small>Approximate network location, not device GPS.</small>
    `;

    if (threatMapState.markers.has(ip)) {
        const marker = threatMapState.markers.get(ip);

        marker.setLatLng([
            location.latitude,
            location.longitude
        ]);

        marker.setStyle({
            color,
            fillColor: color
        });

        marker.setPopupContent(popup);

    } else {
        const marker = L.circleMarker(
            [location.latitude, location.longitude],
            {
                radius:
                    severity === 'critical' || severity === 'high'
                        ? 9
                        : 7,
                color,
                fillColor: color,
                fillOpacity: 0.72,
                weight: 2
            }
        ).addTo(threatMapState.map);

        marker.bindPopup(popup);

        threatMapState.markers.set(ip, marker);
    }

    threatMapState.map.setView(
        [location.latitude, location.longitude],
        Math.max(threatMapState.map.getZoom(), 2),
        { animate: true }
    );
}

/* ================================
   IP GEOLOCATION
================================ */

async function lookupThreatIP(ip, event) {
    if (threatMapState.geoCache.has(ip)) {
        addThreatMarker(
            ip,
            threatMapState.geoCache.get(ip),
            event
        );

        return;
    }

    const controller = new AbortController();

    const timeout = setTimeout(() => {
        controller.abort();
    }, 8000);

    try {
        const response = await fetch(
            `https://ipwho.is/${encodeURIComponent(ip)}`,
            {
                signal: controller.signal
            }
        );

        if (!response.ok) {
            throw new Error(
                `Geolocation HTTP ${response.status}`
            );
        }

        const data = await response.json();

        if (
            !data.success ||
            !Number.isFinite(Number(data.latitude)) ||
            !Number.isFinite(Number(data.longitude))
        ) {
            throw new Error(
                data.message || 'No geolocation data returned'
            );
        }

        const location = {
            latitude: Number(data.latitude),
            longitude: Number(data.longitude),
            city: data.city || '',
            region: data.region || '',
            country: data.country || ''
        };

        threatMapState.geoCache.set(ip, location);

        addThreatMarker(ip, location, event);

        addMapActivity(
            event,
            [
                location.city,
                location.country
            ].filter(Boolean).join(', ') || 'Mapped'
        );

        mapSetText(
            'map-status',
            'ONLINE · GEOLOCATION ACTIVE'
        );

    } catch (error) {
        console.warn(
            'IP geolocation unavailable:',
            ip,
            error
        );

        addMapActivity(
            event,
            'Geolocation unavailable'
        );

        mapSetText(
            'map-status',
            'PARTIAL · GEOLOCATION UNAVAILABLE'
        );

    } finally {
        clearTimeout(timeout);
    }
}

/* ================================
   MAP QUEUE
================================ */

async function processThreatMapQueue() {
    if (threatMapState.processing) {
        return;
    }

    threatMapState.processing = true;

    try {
        while (threatMapState.queue.length) {
            const item = threatMapState.queue.shift();

            await lookupThreatIP(
                item.ip,
                item.event
            );
        }
    } finally {
        threatMapState.processing = false;
    }
}

/* ================================
   ADD EVENT TO MAP
================================ */

function addEventToThreatMap(event) {
    if (
        !event ||
        !document.getElementById('threat-map')
    ) {
        return;
    }

    const ip = String(
        event.source_ip || ''
    ).trim();

    if (!ip) {
        addMapActivity(event, 'No source IP');
        return;
    }

    mapSetText('map-last-ip', ip);

    // Never send local/private IPs to geolocation provider.
    if (!isPublicIP(ip)) {
        threatMapState.localIPs.add(ip);

        updateThreatMapCounters();

        addMapActivity(
            event,
            'LOCALHOST / PRIVATE NETWORK'
        );

        return;
    }

    threatMapState.remoteIPs.add(ip);

    updateThreatMapCounters();

    if (threatMapState.geoCache.has(ip)) {
        addThreatMarker(
            ip,
            threatMapState.geoCache.get(ip),
            event
        );

        addMapActivity(event, 'Mapped from cache');

        return;
    }

    if (threatMapState.queued.has(ip)) {
        return;
    }

    if (
        threatMapState.geoCache.size +
        threatMapState.queued.size >=
        threatMapState.maxLookups
    ) {
        addMapActivity(
            event,
            'Lookup cap reached for this page session'
        );

        return;
    }

    threatMapState.queued.add(ip);

    threatMapState.queue.push({
        ip,
        event
    });

    processThreatMapQueue();
}

/* ================================
   INITIALIZE MAP
================================ */

function initializeThreatMap() {
    const mapElement =
        document.getElementById('threat-map');

    if (!mapElement) {
        return;
    }

    if (typeof L === 'undefined') {
        mapSetText(
            'map-status',
            'ERROR · LEAFLET NOT LOADED'
        );

        mapElement.textContent =
            'Map library could not be loaded. Check your internet connection.';

        return;
    }

    if (threatMapState.map) {
        return;
    }

    threatMapState.map = L.map('threat-map', {
        worldCopyJump: true,
        scrollWheelZoom: true
    }).setView([20, 0], 2);

    L.tileLayer(
        'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
        {
            attribution:
                '&copy; OpenStreetMap &copy; CARTO',
            subdomains: 'abcd',
            maxZoom: 19
        }
    ).addTo(threatMapState.map);

    mapSetText(
        'map-status',
        'ONLINE · WAITING FOR EVENTS'
    );

    updateThreatMapCounters();

    setTimeout(() => {
        if (threatMapState.map) {
            threatMapState.map.invalidateSize();
        }
    }, 150);
}

/* =====================================================
   EVENTS
===================================================== */

async function loadInitialEvents() {
    const eventData = await api('/api/events?limit=80');

    knownEventIds.clear();

    eventData.forEach(event => {
        rememberEvent(event.id);
        addEventToThreatMap(event);
    });

    if (events) {
        events.innerHTML =
            eventData.map(renderEvent).join('') ||
            '<tr><td colspan="5">No events detected.</td></tr>';
    }
}

function addLiveEvent(event) {
    if (!event || !rememberEvent(event.id)) {
        return;
    }

    if (!events) {
        return;
    }

    const emptyRow =
        events.querySelector('td[colspan="5"]');

    if (emptyRow) {
        events.innerHTML = '';
    }

    events.insertAdjacentHTML(
        'afterbegin',
        renderEvent(event)
    );

    addEventToThreatMap(event);

    while (events.children.length > MAX_EVENTS) {
        events.lastElementChild.remove();
    }

    refreshOverview();
    scheduleThreatRefresh();
}

/* =====================================================
   DASHBOARD REFRESH
===================================================== */

async function refreshOverview() {
    try {
        const overview = await api('/api/overview');

        if (total) {
            total.textContent = overview.total_events ?? 0;
        }

        if (high) {
            high.textContent = overview.high_alerts ?? 0;
        }

        if (hp) {
            hp.textContent = overview.honeypot_events ?? 0;
        }

        if (honey) {
            honey.textContent = overview.honeytoken_events ?? 0;
        }

    } catch (error) {
        console.error('Overview error:', error);
    }
}

async function refreshTokens() {
    try {
        const tokenData = await api('/api/tokens');

        if (!tokens) {
            return;
        }

        tokens.innerHTML = tokenData.map(token => `
            <span class="token">
                ${esc(token.token_type)} ·
                ${esc(token.label)} ·
                ${esc(token.id)}
            </span>
        `).join('') || 'No decoys created yet.';

    } catch (error) {
        console.error('Token refresh error:', error);
    }
}

async function refresh() {
    await Promise.all([
        refreshOverview(),
        refreshTokens()
    ]);
}

/* =====================================================
   WEBSOCKET LIVE MONITORING
===================================================== */

function connectLiveMonitoring() {
    if (
        liveSocket &&
        (
            liveSocket.readyState === WebSocket.OPEN ||
            liveSocket.readyState === WebSocket.CONNECTING
        )
    ) {
        return;
    }

    const protocol =
        location.protocol === 'https:' ? 'wss:' : 'ws:';

    const socketUrl =
        `${protocol}//${location.host}/ws/events`;

    liveSocket = new WebSocket(socketUrl);

    liveSocket.onopen = async () => {
        console.log(
            'PHANTOM Live Monitoring connected.'
        );

        clearTimeout(reconnectTimer);

        if (heartbeatTimer) {
            clearInterval(heartbeatTimer);
        }

        try {
            await loadInitialEvents();
            await refreshOverview();

        } catch (error) {
            console.error(
                'Reconnect sync error:',
                error
            );
        }

        heartbeatTimer = setInterval(() => {
            if (
                liveSocket?.readyState === WebSocket.OPEN
            ) {
                liveSocket.send('ping');
            }
        }, 25000);
    };

    liveSocket.onmessage = message => {
        try {
            if (message.data === 'pong') {
                return;
            }

            const payload = JSON.parse(message.data);

            if (payload.type === 'new_event') {
                addLiveEvent(payload.data);
            }

            if (payload.type === 'connection') {
                console.log(payload.message);
            }

        } catch (error) {
            console.error(
                'WebSocket message error:',
                error
            );
        }
    };

    liveSocket.onclose = () => {
        console.warn(
            'Live connection closed. Reconnecting...'
        );

        if (heartbeatTimer) {
            clearInterval(heartbeatTimer);
            heartbeatTimer = null;
        }

        clearTimeout(reconnectTimer);

        reconnectTimer = setTimeout(
            connectLiveMonitoring,
            3000
        );
    };

    liveSocket.onerror = error => {
        console.error('WebSocket error:', error);

        liveSocket.close();
    };
}

/* =====================================================
   THREAT INTELLIGENCE v1.4
===================================================== */

function scheduleThreatRefresh() {
    if (threatRefreshTimer) {
        return;
    }

    threatRefreshTimer = setTimeout(async () => {
        threatRefreshTimer = null;

        await loadThreatIntelligence();

    }, 2000);
}

/* ================================
   RISK SCORE RENDERING
================================ */

function renderRiskScores(items = []) {
    const box = document.getElementById('risk-scores');

    if (!box) {
        return;
    }

    if (!items.length) {
        box.innerHTML =
            '<p class="analytics-empty">No risk data available.</p>';

        return;
    }

    box.innerHTML = items.map(item => {
        const score = Math.max(
            0,
            Math.min(100, Number(item.risk_score) || 0)
        );

        const category =
            String(item.risk_category || 'unknown');

        const ipClass =
            String(item.ip_class || 'unknown');

        const fillClass =
            score >= 70
                ? 'high'
                : score < 30
                    ? 'low'
                    : '';

        const classifications =
            Array.isArray(item.classifications)
                ? item.classifications
                : [];

        return `
            <div class="risk-item">

                <div class="risk-heading">
                    <strong>
                        ${esc(item.source_ip || 'Unknown IP')}
                    </strong>

                    <span class="risk-score">
                        ${score}/100
                    </span>
                </div>

                <div class="risk-track">
                    <div
                        class="risk-fill ${fillClass}"
                        style="width:${score}%"
                    ></div>
                </div>

                <small>
                    ${esc(ipClass)} · ${esc(category)}
                </small>

                <div>
                    ${classifications.map(value => `
                        <span class="classification-tag">
                            ${esc(value)}
                        </span>
                    `).join('')}
                </div>

                <small>
                    SSH: ${Number(item.ssh_attempts) || 0}
                    · HTTP: ${Number(item.http_attempts) || 0}
                    · Events: ${Number(item.event_count) || 0}
                </small>

            </div>
        `;
    }).join('');
}

/* ================================
   ATTACK FREQUENCY
================================ */

function renderAttackFrequency(items = []) {
    const box = document.getElementById('attack-frequency');

    if (!box) {
        return;
    }

    if (!items.length) {
        box.innerHTML =
            '<p class="analytics-empty">No frequency data available.</p>';

        return;
    }

    box.innerHTML = items.map(item => `
        <div class="frequency-item">

            <span>
                ${esc(item.source_ip || 'Unknown IP')}
            </span>

            <span class="frequency-count">
                ${Number(item.event_count) || 0} events
            </span>

        </div>
    `).join('');
}

/* ================================
   THREAT CLASSIFICATIONS
================================ */

function renderClassifications(items = []) {
    const box = document.getElementById('threat-classifications');

    if (!box) {
        return;
    }

    const counts = {};

    items.forEach(item => {
        const classifications =
            Array.isArray(item.classifications)
                ? item.classifications
                : [];

        classifications.forEach(value => {
            counts[value] = (counts[value] || 0) + 1;
        });
    });

    const entries = Object.entries(counts);

    if (!entries.length) {
        box.innerHTML =
            '<p class="analytics-empty">No classifications detected.</p>';

        return;
    }

    box.innerHTML = entries.map(([name, count]) => `
        <div class="frequency-item">

            <span>${esc(name)}</span>

            <span class="frequency-count">
                ${count}
            </span>

        </div>
    `).join('');
}

/* ================================
   ATTACK TIMELINE
================================ */

function renderAttackTimeline(items = []) {
    const box = document.getElementById('attack-timeline');

    if (!box) {
        return;
    }

    if (!items.length) {
        box.innerHTML =
            '<p class="analytics-empty">No timeline events available.</p>';

        return;
    }

    box.innerHTML = items.slice(0, 30).map(item => `
        <div class="timeline-item">

            <strong>
                ${esc(item.event_type || 'Security event')}
            </strong>

            <p>
                ${esc(item.source_ip || 'Unknown IP')}
                · ${esc(item.severity || 'unknown')}
            </p>

            <p>
                ${esc(item.summary || '')}
            </p>

            <small>
                ${esc(item.timestamp || '')}
            </small>

        </div>
    `).join('');
}

/* ================================
   LOAD THREAT INTELLIGENCE
================================ */

async function loadThreatIntelligence() {
    const levelElement =
        document.getElementById('threat-level');

    const summaryElement =
        document.getElementById('threat-summary');

    const countElement =
        document.getElementById('threat-count');

    const ipsElement =
        document.getElementById('threat-ips');

    const eventsElement =
        document.getElementById('threat-events');

    const listElement =
        document.getElementById('threat-list');

    if (!levelElement) {
        return;
    }

    try {
        const report =
            await api('/api/threat-intelligence');

        const level =
            String(report.threat_level || 'low').toLowerCase();

        levelElement.textContent =
            level.toUpperCase();

        levelElement.className =
            'threat-level ' + level;

        if (countElement) {
            countElement.textContent =
                report.threat_count ?? 0;
        }

        if (ipsElement) {
            ipsElement.textContent =
                report.unique_source_ips ?? 0;
        }

        if (eventsElement) {
            eventsElement.textContent =
                report.total_events ?? 0;
        }

        const descriptions = {
            low: 'No significant threat patterns detected.',
            medium: 'Activity patterns require monitoring. Local lab activity is not proof of an external attacker.',
            high: 'High-risk activity patterns detected. Investigate source classification.',
            critical: 'Critical threat indicators detected. Investigate and verify immediately.'
        };

        if (summaryElement) {
            summaryElement.textContent =
                descriptions[level] ||
                'Threat report generated.';
        }

        const threats =
            Array.isArray(report.threats)
                ? report.threats
                : [];

        if (listElement) {
            if (!threats.length) {
                listElement.innerHTML =
                    '<p class="sev-low">No threat rules triggered.</p>' +
                    '<p>Continue monitoring security events.</p>';

            } else {
                listElement.innerHTML = threats.map(threat => `
                    <div class="threat-item">

                        <strong class="sev-${esc(threat.severity || 'medium')}">
                            âš  ${esc(threat.type || 'Threat detected')}
                        </strong>

                        <p>
                            ${esc(threat.description || '')}
                        </p>

                        <small>
                            Source: ${esc(threat.source_ip || 'Unknown')}
                            · Events: ${esc(threat.count ?? 0)}
                        </small>

                    </div>
                `).join('');
            }
        }

        // v1.4 analytics
        renderRiskScores(report.ip_risk_scores || []);

        renderAttackFrequency(
            report.attack_frequency || []
        );

        renderClassifications(report.ip_risk_scores || []);

        renderAttackTimeline(report.attack_timeline || []);

    } catch (error) {
        console.error(
            'Threat intelligence error:',
            error
        );

        levelElement.textContent = 'ERROR';

        levelElement.className =
            'threat-level critical';

        if (summaryElement) {
            summaryElement.textContent =
                'Unable to load threat intelligence report.';
        }

        if (listElement) {
            listElement.textContent = error.message;
        }
    }
}

/* =====================================================
   DECEPTION ASSETS
===================================================== */

async function createItem(kind) {
    const endpoints = {
        credential: '/api/decoys/credential',
        file: '/api/decoys/file',
        canary: '/api/decoys/canary'
    };

    const endpoint = endpoints[kind];

    if (!endpoint) {
        return;
    }

    if (result) {
        result.textContent =
            'Creating deception asset...';
    }

    try {
        const response = await api(
            endpoint,
            {
                method: 'POST'
            }
        );

        if (result) {
            result.textContent =
                JSON.stringify(response, null, 2);
        }

        await refresh();
        await loadThreatIntelligence();

    } catch (error) {
        if (result) {
            result.textContent =
                'Creation error: ' + error.message;
        }
    }
}

/* =====================================================
   GROQ AI ANALYST
===================================================== */

async function analyze() {
    if (analysis) {
        analysis.textContent =
            'PHANTOM AI is analyzing recent security events...';
    }

    try {
        const response = await api(
            '/api/analyze',
            {
                method: 'POST'
            }
        );

        if (analysis) {
            analysis.textContent =
                response.analysis ||
                JSON.stringify(response, null, 2);
        }

    } catch (error) {
        if (analysis) {
            analysis.textContent =
                'AI analysis error: ' + error.message;
        }
    }
}

/* =====================================================
   INITIALIZE DASHBOARD
===================================================== */

async function initializeDashboard() {
    console.log(
        'CODE HUNTER PHANTOM v1.4 initializing...'
    );

    initializeThreatMap();

    try {
        await refresh();

        await loadInitialEvents();

        await loadThreatIntelligence();

    } catch (error) {
        console.error(
            'Dashboard initialization error:',
            error
        );
    }

    connectLiveMonitoring();

    console.log(
        'PHANTOM dashboard initialization completed.'
    );
}

/* ================================
   PERIODIC REFRESH
================================ */

// Initialize dashboard
initializeDashboard();

// Overview and decoy refresh
setInterval(refresh, 10000);

// Threat intelligence refresh
setInterval(loadThreatIntelligence, 15000);



