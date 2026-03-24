const tableState = [];
const maxRows = 10;

const elements = {
    connectionStatus: document.getElementById("connection-status"),
    streamMode: document.getElementById("stream-mode"),
    flowCount: document.getElementById("flow-count"),
    topRisk: document.getElementById("top-risk"),
    topRiskNote: document.getElementById("top-risk-note"),
    latestRoute: document.getElementById("latest-route"),
    latestLabel: document.getElementById("latest-label"),
    spotlightRisk: document.getElementById("spotlight-risk"),
    spotlightTitle: document.getElementById("spotlight-title"),
    spotlightMeta: document.getElementById("spotlight-meta"),
    captureBanner: document.getElementById("capture-banner"),
    captureBannerTitle: document.getElementById("capture-banner-title"),
    captureBannerText: document.getElementById("capture-banner-text"),
    captureBannerCount: document.getElementById("capture-banner-count"),
    captureBannerTime: document.getElementById("capture-banner-time"),
    tableBody: document.getElementById("flow-table-body"),
};

const riskPriority = {
    "Very High": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Minimal": 1,
};

const riskClass = {
    "Very High": "risk-critical",
    "High": "risk-high",
    "Medium": "risk-medium",
    "Low": "risk-low",
    "Minimal": "risk-minimal",
};

const trafficChart = new Chart(document.getElementById("trafficChart"), {
    type: "bar",
    data: {
        labels: [],
        datasets: [{
            label: "Observed flows",
            data: [],
            borderRadius: 10,
            backgroundColor: [
                "#22c55e",
                "#14b8a6",
                "#06b6d4",
                "#f59e0b",
                "#f97316",
                "#ef4444",
                "#8b5cf6",
                "#ec4899",
            ],
        }],
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                display: false,
            },
        },
        scales: {
            x: {
                ticks: {
                    color: "#cbd5e1",
                },
                grid: {
                    display: false,
                },
            },
            y: {
                beginAtZero: true,
                ticks: {
                    color: "#94a3b8",
                    precision: 0,
                },
                grid: {
                    color: "rgba(148, 163, 184, 0.12)",
                },
            },
        },
    },
});

function setConnectionState(label, detail) {
    elements.connectionStatus.textContent = label;
    elements.streamMode.textContent = detail;
}

function updateCaptureBanner(mode) {
    const isReal = String(mode || "").toLowerCase().includes("real");
    elements.captureBanner.className = `capture-banner ${isReal ? "capture-banner-live" : "capture-banner-idle"}`;
    elements.captureBannerTitle.textContent = isReal ? "Real Capture Active" : "Demo Stream Active";
    elements.captureBannerText.textContent = isReal
        ? "Live packets are being inspected with the original IDS models."
        : "Synthetic flows are being generated for presentation or fallback mode.";
}

function updateCaptureStats() {
    const latest = tableState[0];
    elements.captureBannerCount.textContent = `${tableState.length} recent flows`;
    elements.captureBannerTime.textContent = latest ? `Last update ${latest[7]}` : "No updates yet";
}

function updateTable() {
    if (!tableState.length) {
        elements.tableBody.innerHTML = '<tr class="empty-row"><td colspan="14">Traffic entries will appear here when the stream starts.</td></tr>';
        return;
    }

    elements.tableBody.innerHTML = tableState.map((row) => {
        const risk = row[12];
        const badgeClass = riskClass[risk] || "risk-neutral";
        return `
            <tr>
                <td>${row[0]}</td>
                <td>${row[1]}</td>
                <td>${row[2]}</td>
                <td>${row[3]}</td>
                <td>${row[4]}</td>
                <td>${row[5]}</td>
                <td>${row[6]}</td>
                <td>${row[7]}</td>
                <td>${row[8]}</td>
                <td>${row[9]}</td>
                <td>${row[10]}</td>
                <td>${row[11]}</td>
                <td><span class="risk-chip ${badgeClass}">${risk}</span></td>
                <td><a class="detail-link" href="/flow-detail?flow_id=${row[0]}">View</a></td>
            </tr>
        `;
    }).join("");
}

function updateSummary(summary) {
    if (!summary) {
        return;
    }

    elements.flowCount.textContent = String(tableState.length);
    elements.latestRoute.textContent = `${summary.source} -> ${summary.destination}`;
    elements.latestLabel.textContent = `${summary.classification} with score ${summary.probability.toFixed(2)}`;
    elements.topRisk.textContent = summary.risk;
    elements.topRiskNote.textContent = `${summary.classification} on flow #${summary.flow_id}`;
    elements.streamMode.textContent = summary.mode;
    updateCaptureBanner(summary.mode);
    elements.spotlightRisk.className = `risk-chip ${riskClass[summary.risk] || "risk-neutral"}`;
    elements.spotlightRisk.textContent = summary.risk;
    elements.spotlightTitle.textContent = `${summary.classification} detected on flow #${summary.flow_id}`;
    elements.spotlightMeta.textContent = `${summary.source} -> ${summary.destination} with confidence ${summary.probability.toFixed(2)}`;
}

function updateTopRiskFromTable() {
    if (!tableState.length) {
        return;
    }

    const highest = tableState.reduce((best, row) => {
        return (riskPriority[row[12]] || 0) > (riskPriority[best[12]] || 0) ? row : best;
    }, tableState[0]);

    elements.topRisk.textContent = highest[12];
    elements.topRiskNote.textContent = `${highest[10]} on flow #${highest[0]}`;
}

function updateChart(ips) {
    trafficChart.data.labels = ips.map((entry) => entry.SourceIP);
    trafficChart.data.datasets[0].data = ips.map((entry) => entry.count);
    trafficChart.update();
}

function revealOnLoad() {
    document.querySelectorAll(".reveal").forEach((node, index) => {
        window.setTimeout(() => {
            node.classList.add("visible");
        }, 120 * index);
    });
}

document.addEventListener("DOMContentLoaded", () => {
    revealOnLoad();
    updateCaptureBanner("Waiting");

    const socket = io("/test", {
        transports: ["websocket", "polling"],
    });

    socket.on("connect", () => {
        setConnectionState("Live", "Connected to Socket.IO stream");
    });

    socket.on("disconnect", () => {
        setConnectionState("Offline", "Connection lost");
    });

    socket.on("connect_error", () => {
        setConnectionState("Issue", "Could not connect to backend");
    });

    socket.on("newresult", (message) => {
        if (tableState.length >= maxRows) {
            tableState.pop();
        }
        tableState.unshift(message.result);

        updateTable();
        updateSummary(message.summary);
        updateTopRiskFromTable();
        updateChart(message.ips || []);
        updateCaptureStats();
    });
});
