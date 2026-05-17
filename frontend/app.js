const btnStart = document.getElementById('btn-start');
const btnStop = document.getElementById('btn-stop');
const statusBadge = document.getElementById('status-badge');
const liveKeystrokes = document.getElementById('live-keystrokes');
const statTotal = document.getElementById('stat-total');
const statSpeed = document.getElementById('stat-speed');
const statExposures = document.getElementById('stat-exposures');
const detectionsTbody = document.getElementById('detections-tbody');

let ws;
let isRunning = false;
let totalKeys = 0;
let sessionStartTime = null;
let exposureCount = 0;

// Initialize Dashboard
async function checkStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        updateUIStatus(data.running);
    } catch (e) {
        console.error("Error fetching status", e);
    }
}

async function loadInitialDetections() {
    try {
        const res = await fetch('/api/detections');
        const data = await res.json();
        if (data.detections) {
            data.detections.reverse().forEach(det => addDetectionToTable(det, false));
            exposureCount = data.detections.length;
            statExposures.innerText = exposureCount;
        }
    } catch (e) {
        console.error("Error fetching initial detections", e);
    }
}

function updateUIStatus(running) {
    isRunning = running;
    if (running) {
        statusBadge.innerText = "Monitoring Active";
        statusBadge.className = "badge active";
        btnStart.disabled = true;
        btnStop.disabled = false;
        if (!sessionStartTime) sessionStartTime = new Date();
    } else {
        statusBadge.innerText = "Inactive";
        statusBadge.className = "badge stopped";
        btnStart.disabled = false;
        btnStop.disabled = true;
        sessionStartTime = null;
    }
}

function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${protocol}//${window.location.host}/ws`);

    ws.onmessage = (event) => {
        const message = JSON.parse(event.data);
        if (message.type === 'KEYSTROKE') {
            handleKeystroke(message.data);
        } else if (message.type === 'DETECTION') {
            handleDetection(message.data);
        }
    };

    ws.onclose = () => {
        setTimeout(connectWebSocket, 3000); // Reconnect
    };
}

function handleKeystroke(data) {
    totalKeys++;
    statTotal.innerText = totalKeys;

    // Calculate Speed (Keys Per Minute)
    if (sessionStartTime) {
        const now = new Date();
        const minutes = (now - sessionStartTime) / 60000;
        if (minutes > 0) {
            statSpeed.innerText = Math.round(totalKeys / minutes);
        }
    }

    // Add to terminal
    const span = document.createElement('span');
    if (data.key.startsWith('[')) {
        span.className = 'key-badge';
        span.innerText = data.key;
    } else {
        span.innerText = data.key;
    }

    // Insert before the blinking cursor
    const cursor = liveKeystrokes.querySelector('.blinking-cursor');
    liveKeystrokes.insertBefore(span, cursor);

    // Keep terminal scroll at bottom
    liveKeystrokes.scrollTop = liveKeystrokes.scrollHeight;
}

function handleDetection(data) {
    exposureCount++;
    statExposures.innerText = exposureCount;
    addDetectionToTable(data, true);
}

function addDetectionToTable(data, animate) {
    const tr = document.createElement('tr');
    if (animate) {
        tr.className = 'new-detection';
    }

    const severityClass = data.severity === 'HIGH' ? 'severity-high' : 'severity-medium';

    tr.innerHTML = `
        <td>${data.timestamp}</td>
        <td><strong>${data.detected_type}</strong></td>
        <td>${data.confidence}%</td>
        <td><small class="text-muted">${data.window_title}</small></td>
        <td style="font-family: monospace;">${data.redacted_value}</td>
        <td><span class="${severityClass}">${data.severity}</span></td>
    `;

    detectionsTbody.prepend(tr);
}

// Button Events
btnStart.addEventListener('click', async () => {
    await fetch('/api/start', { method: 'POST' });
    updateUIStatus(true);
});

btnStop.addEventListener('click', async () => {
    await fetch('/api/stop', { method: 'POST' });
    updateUIStatus(false);
});

// Init
checkStatus();
loadInitialDetections();
connectWebSocket();
