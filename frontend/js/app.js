let API_BASE_URL = window.DLS_CONFIG.API_BASE_URLS[
    window.DLS_CONFIG.DEFAULT_ENVIRONMENT
];

window.setDLSBackend = function(environment) {
    if (
        environment === "private" &&
        !window.DLS_CONFIG.ALLOW_PRIVATE_ENVIRONMENT
    ) {
        return;
    }

    const selectedURL = window.DLS_CONFIG.API_BASE_URLS[environment];

    if (!selectedURL) {
        return;
    }

    API_BASE_URL = selectedURL;

    const errorElement = document.getElementById("loginError");
    if (errorElement) {
        errorElement.hidden = true;
    }
};
let accessToken = null;
let currentRole = null;
let currentUsername = null;
let incidentsData = [];
let incidentTrendChart = null;
let severityChart = null;
let networkProtocolChart = null;
let networkDestinationChart = null;
let networkTrafficChart = null;
let reportSeverityChart = null;
let reportTrendChart = null;

document.addEventListener("DOMContentLoaded", () => {
    const environmentSelector = document.getElementById("backendEnvironment");
    if (
        environmentSelector &&
        !window.DLS_CONFIG.ALLOW_PRIVATE_ENVIRONMENT
    ) {
        const privateOption = environmentSelector.querySelector(
            'option[value="private"]'
        );

        if (privateOption) {
            privateOption.remove();
        }
    }
    initializeUBA();
    initializeLogin();
    initializeNavigation();
    initializeIncidentFilters();
    initializeLogout();
    initializeSplunkEvents();
    initializeReports();
    initializeAuditLogs();
    initializeUserManagement();
    restoreSession();
    initializeNetworkMonitoring();
});
function restoreSession() {

    const savedToken = sessionStorage.getItem("dls_access_token");
    const savedRole = sessionStorage.getItem("dls_user_role");
    const savedUsername = sessionStorage.getItem("dls_username");

    if (!savedToken || !savedRole || !savedUsername) {
        return;
    }

    accessToken = savedToken;
    currentRole = savedRole;
    currentUsername = savedUsername;

    document.getElementById("loginScreen").hidden = true;
    document.getElementById("dashboardApp").hidden = false;

    updateUserInformation();
    showPage("dashboard");

    loadIncidents();
}

function initializeLogin() {
    const form = document.getElementById("loginForm");
    if (!form) return;

    form.addEventListener("submit", async event => {
        event.preventDefault();

        const username = document.getElementById("username")?.value.trim();
        const password = document.getElementById("password")?.value;
        const error = document.getElementById("loginError");
        const button = document.getElementById("loginButton");

        try {
            if (error) {
                error.hidden = true;
                error.textContent = "";
            }

            if (button) button.disabled = true;

            const response = await fetch(`${API_BASE_URL}/auth/login`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json"
                },
                body: JSON.stringify({ username, password })
            });

            const data = await readResponse(response);

            if (!response.ok) {
                throw new Error(data.message || "Invalid username or password.");
            }

            if (!data.accessToken) {
                throw new Error("Login response did not contain an access token.");
            }

            accessToken = data.accessToken;
            currentRole = data.role;
            currentUsername = data.username || username;

            sessionStorage.setItem("dls_access_token", accessToken);
            sessionStorage.setItem("dls_user_role", currentRole);
            sessionStorage.setItem("dls_username", currentUsername);

            document.getElementById("loginScreen").hidden = true;
            document.getElementById("dashboardApp").hidden = false;

            updateUserInformation();
            showPage("dashboard");
            await loadIncidents();

        } catch (err) {
            if (error) {
                error.textContent = err.message;
                error.hidden = false;
            } else {
                alert(err.message);
            }
        } finally {
            if (button) button.disabled = false;
        }
    });
}

function updateUserInformation() {

    const element = document.getElementById("loggedInUser");
    const roleElement = document.getElementById("loggedInRole");
    const initialsElement = document.getElementById("profileInitials");

    if (element) {
        element.textContent = currentUsername || "User";
    }

    if (roleElement) {
        roleElement.textContent = currentRole || "ANALYST";
    }

    if (initialsElement) {
        const initials = (currentUsername || "U")
            .split(/[\s._-]+/)
            .filter(Boolean)
            .map(part => part.charAt(0))
            .join("")
            .substring(0, 2)
            .toUpperCase();

        initialsElement.textContent = initials || "U";
    }

    const userManagementLink = document.querySelector(
        '.nav-item[data-page="userManagement"]'
    );

    if (userManagementLink) {
        userManagementLink.hidden = currentRole !== "SUPERVISOR";
    }
}

async function readResponse(response) {
    if (response.status === 204) return null;

    const text = await response.text();

    if (!text) return {};

    try {
        return JSON.parse(text);
    } catch {
        return { message: text };
    }
}

async function apiRequest(endpoint, options = {}) {
    if (!accessToken) {
        throw new Error("Authentication required. Please log in.");
    }

    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        ...options,
        headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            ...options.headers,
            Authorization: `Bearer ${accessToken}`
        }
    });

    if (response.status === 401) {
        logout();
        throw new Error("Session expired. Please log in again.");
    }

    const data = await readResponse(response);

    if (!response.ok) {
        throw new Error(
            data?.message ||
            data?.error ||
            `Request failed: ${response.status}`
        );
    }

    return data;
}

async function loadIncidents() {
    try {
        const data = await apiRequest("/incidents");

        incidentsData = Array.isArray(data) ? data : [];

        updateDashboardMetrics();
        renderRecentIncidents();
        renderAllIncidents();
        renderInvestigations();
        updateIncidentCharts();

        await loadDashboardLiveWidgets();

    } catch (err) {
        console.error("Unable to load incidents:", err);
    }
}

function setText(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value ?? "--";
    }
}

async function loadDashboardLiveWidgets() {
    renderDashboardThreatFeed();

    await Promise.allSettled([
        loadDashboardDataTransfer(),
        loadDashboardUBASummary()
    ]);
}


function renderDashboardThreatFeed() {
    const container = document.getElementById("threatFeed");
    if (!container) return;

    container.replaceChildren();

    const incidents = [...incidentsData]
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .slice(0, 10);

    if (!incidents.length) {
        const empty = document.createElement("div");
        empty.className = "threat-empty";
        empty.textContent = "No incidents recorded. Threat feed is waiting for detection events.";
        container.appendChild(empty);
        return;
    }

    function createThreatItem(incident, forDialog = false) {
        const item = document.createElement("div");
        item.className = "threat-item";
        item.dataset.incidentId = incident.id;
        item.dataset.severity = String(
            incident.severity || "INFO"
        ).toUpperCase();

        const severity = String(incident.severity || "INFO").toLowerCase();

        const icon = document.createElement("span");
        icon.className = `threat-icon ${severity}-icon`;
        icon.textContent =
            ["critical", "high"].includes(severity) ? "!" : "i";

        const content = document.createElement("div");
        content.className = "threat-item-content";

        const heading = document.createElement("h4");
        heading.textContent =
            `${formatIncidentId(incident.id)} · ${incident.title || "Security incident"}`;

        const description = document.createElement("p");
        description.textContent =
            `${incident.severity || "UNKNOWN"} · ${incident.status || "UNKNOWN"} · ` +
            `${incident.username || "Unknown user"} on ${incident.hostname || "Unknown host"}`;

        const time = document.createElement("small");
        time.textContent = formatDate(incident.createdAt);

        content.append(heading, description, time);
        item.append(icon, content);

        item.tabIndex = 0;
        item.setAttribute("role", "button");
        item.setAttribute(
            "aria-label",
            `Open incident ${incident.id}: ${incident.title || "Security incident"}`
        );

        if (forDialog) {
            item.classList.add("threat-dialog-item");
        }

        return item;
    }

    const track = document.createElement("div");
    track.className = "threat-feed-track";

    const firstList = document.createElement("div");
    firstList.className = "threat-feed-list";

    incidents.forEach(incident => {
        firstList.appendChild(createThreatItem(incident));
    });

    track.appendChild(firstList);

    const secondList = firstList.cloneNode(true);
    secondList.setAttribute("aria-hidden", "true");
    secondList.classList.add("threat-feed-list-copy");

    track.appendChild(secondList);
    container.appendChild(track);

    container.style.cursor = "pointer";
    container.setAttribute("role", "button");
    container.setAttribute("tabindex", "0");
    container.setAttribute("aria-label", "Open expanded live threat feed");

    container.onclick = () => openLiveThreatFeedDialog(incidents);

    container.onkeydown = event => {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            openLiveThreatFeedDialog(incidents);
        }
    };
}

function openLiveThreatFeedDialog(incidents) {
    let dialog = document.getElementById("liveThreatFeedDialog");

    if (!dialog) {
        dialog = document.createElement("dialog");
        dialog.id = "liveThreatFeedDialog";
        dialog.className = "live-threat-dialog";
        document.body.appendChild(dialog);
    }

    dialog.replaceChildren();

    const header = document.createElement("div");
    header.className = "live-threat-dialog-header";

    const titleArea = document.createElement("div");

    const title = document.createElement("h2");
    title.textContent = "Live Threat Feed";

    const subtitle = document.createElement("p");
    subtitle.textContent =
        "Incident activity · Scroll manually to review incidents";

    titleArea.append(title, subtitle);

    const closeButton = document.createElement("button");
    closeButton.type = "button";
    closeButton.className = "live-threat-close";
    closeButton.textContent = "×";
    closeButton.setAttribute("aria-label", "Close threat feed");

    closeButton.addEventListener("click", () => dialog.close());

    header.append(titleArea, closeButton);

    const status = document.createElement("div");
    status.className = "live-threat-status";

    const statusDot = document.createElement("span");
    statusDot.className = "live-threat-status-dot";

    const statusText = document.createElement("span");
    statusText.textContent = "INCIDENT DATABASE";

    status.append(statusDot, statusText);

    const viewport = document.createElement("div");
    viewport.className = "live-threat-dialog-viewport";

    incidents.forEach(incident => {
        const item = document.createElement("div");
        item.className = "threat-item threat-dialog-item";
        item.tabIndex = 0;
        item.setAttribute("role", "button");

        const severity = String(
            incident.severity || "INFO"
        ).toUpperCase();

        item.dataset.severity = severity;

        const icon = document.createElement("span");
        icon.className =
            `threat-icon ${severity.toLowerCase()}-icon`;

        icon.textContent =
            ["CRITICAL", "HIGH"].includes(severity) ? "!" : "i";

        const content = document.createElement("div");
        content.className = "threat-item-content";

        const heading = document.createElement("h4");
        heading.textContent =
            `${formatIncidentId(incident.id)} · ${incident.title || "Security incident"}`;

        const severityLabel = document.createElement("span");
        severityLabel.className =
            `threat-severity-label severity-${severity.toLowerCase()}`;
        severityLabel.textContent = severity;

        const description = document.createElement("p");
        description.textContent =
            `${incident.status || "UNKNOWN"} · ` +
            `${incident.username || "Unknown user"} on ` +
            `${incident.hostname || "Unknown host"}`;

        const time = document.createElement("small");
        time.textContent = formatDate(incident.createdAt);

        content.append(
            heading,
            severityLabel,
            description,
            time
        );

        item.append(icon, content);

        const openIncident = async () => {
            dialog.close();
            await showIncidentDetails(incident.id);
        };

        item.addEventListener("click", openIncident);

        item.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                openIncident();
            }
        });

        viewport.appendChild(item);
    });

    if (!incidents.length) {
        const empty = document.createElement("p");
        empty.textContent = "No incidents are currently recorded.";
        empty.className = "threat-empty";
        viewport.appendChild(empty);
    }

    const footer = document.createElement("div");
    footer.className = "live-threat-dialog-footer";
    footer.textContent =
        `${incidents.length} recent incidents · Use mouse wheel or scrollbar to navigate`;

    dialog.append(
        header,
        status,
        viewport,
        footer
    );

    if (!dialog.open) {
        dialog.showModal();
    }
}

async function loadDashboardDataTransfer() {
    const valueElement = document.getElementById("dataTransfer");

    const descriptionElement =
        valueElement?.parentElement?.querySelector("p");

    if (!valueElement) return;

    valueElement.textContent = "Loading...";

    if (descriptionElement) {
        descriptionElement.textContent =
            "Retrieving recent Zeek connection telemetry...";
    }

    try {
        const response = await apiRequest(
            "/splunk/network-events?limit=100"
        );

        let rawData = response;

        if (
            rawData &&
            typeof rawData === "object" &&
            !Array.isArray(rawData) &&
            typeof rawData.message === "string"
        ) {
            rawData = rawData.message;
        }

        let events = [];

        if (Array.isArray(rawData)) {
            events = rawData;
        } else if (typeof rawData === "string") {
            events = rawData
                .split(/\r?\n/)
                .filter(line => line.trim())
                .map(line => JSON.parse(line));
        } else if (rawData && typeof rawData === "object") {
            events = [rawData];
        }

        const cutoff = Date.now() - 24 * 60 * 60 * 1000;

        const recentEvents = events
            .map(event => event?.result || event)
            .filter(event => {
                if (
                    !event?.orig_h ||
                    !event?.resp_h ||
                    !event?._time
                ) {
                    return false;
                }

                const timestamp = new Date(event._time).getTime();

                return Number.isFinite(timestamp) &&
                    timestamp >= cutoff;
            });

        const sumBytes = field =>
            recentEvents.reduce((sum, event) => {
                const value = Number(event[field]);

                return sum +
                    (Number.isFinite(value) && value > 0 ? value : 0);
            }, 0);

        const bytesSent = sumBytes("orig_bytes");
        const bytesReceived = sumBytes("resp_bytes");
        const totalBytes = bytesSent + bytesReceived;

        const formatBytes = bytes => {
            if (bytes >= 1024 ** 3) {
                return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
            }

            if (bytes >= 1024 ** 2) {
                return `${(bytes / 1024 ** 2).toFixed(2)} MB`;
            }

            if (bytes >= 1024) {
                return `${(bytes / 1024).toFixed(2)} KB`;
            }

            return `${bytes} Bytes`;
        };

        valueElement.textContent = formatBytes(totalBytes);

        if (descriptionElement) {
            descriptionElement.textContent =
                `${recentEvents.length} network records · ` +
                `${formatBytes(bytesSent)} sent · ` +
                `${formatBytes(bytesReceived)} received · Last 24 hours`;
        }

    } catch (error) {
        console.error("Dashboard network summary failed:", error);

        valueElement.textContent = "Unavailable";

        if (descriptionElement) {
            descriptionElement.textContent =
                "Unable to retrieve Zeek network telemetry.";
        }
    }
}


async function loadDashboardUBASummary() {
    const element = document.getElementById("anomalyCount");
    if (!element) return;
    element.textContent = "Loading...";

    try {
        const response = await apiRequest(
            "/detections/user-behavior?allTime=true"
        );
        const findings = Array.isArray(response?.findings)
            ? response.findings
            : [];

        element.textContent = String(
            response?.findingsCount ?? findings.length
        );
        const description =
            element.parentElement?.querySelector("p");

        if (description) {

            description.textContent =
                `${response?.eventsEvaluated ?? 0} events evaluated · ` +
                `${response?.usersEvaluated ?? 0} users · All stored history`;
        }
    } catch (error) {
        console.error(
            "Dashboard UBA summary failed:",
            error
        );
        element.textContent = "Unavailable";

        const description =
            element.parentElement?.querySelector("p");

        if (description) {
            description.textContent =
                "Unable to retrieve UBA analysis results.";
        }
    }
}

function updateDashboardMetrics() {
    const total = incidentsData.length;

    const critical = incidentsData.filter(
        x => x.severity === "CRITICAL"
    ).length;

    const high = incidentsData.filter(
        x => x.severity === "HIGH"
    ).length;

    const open = incidentsData.filter(
        x => ["OPEN", "INVESTIGATING"].includes(x.status)
    ).length;

    const resolved = incidentsData.filter(
        x => x.status === "RESOLVED"
    ).length;

    setText("totalIncidents", total);
    setText("criticalIncidents", critical);
    setText("highRisk", high);
    setText("openInvestigations", open);
    setText("resolvedIncidents", resolved);

    setText("pageTotalIncidents", total);
    setText("pageCriticalIncidents", critical);
    setText("pageHighIncidents", high);
    setText("pageOpenIncidents", open);
    setText("pageResolvedIncidents", resolved);
}

function formatIncidentId(id) {
    return `INC-${String(id).padStart(3, "0")}`;
}

function createCell(value) {
    const cell = document.createElement("td");
    cell.textContent = value ?? "N/A";
    return cell;
}

function createBadge(value, type) {
    const badge = document.createElement("span");

    badge.className = `${type} ${String(value ?? "").toLowerCase()}`;
    badge.textContent = value ?? "N/A";

    return badge;
}

function renderRecentIncidents() {
    const body = document.getElementById("incidentTableBody");

    if (!body) return;

    body.replaceChildren();

    const recent = [...incidentsData]
        .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
        .slice(0, 5);

    if (!recent.length) {
        const row = document.createElement("tr");
        const cell = createCell("No incidents available.");

        cell.colSpan = 7;

        row.appendChild(cell);
        body.appendChild(row);

        return;
    }

    recent.forEach(incident => {
        const row = document.createElement("tr");

        row.append(
            createCell(formatIncidentId(incident.id)),
            createCell(incident.title),
            createCell(incident.username),
            createCell(incident.hostname)
        );

        const severity = document.createElement("td");
        severity.appendChild(
            createBadge(incident.severity, "severity")
        );

        const status = document.createElement("td");
        status.appendChild(
            createBadge(incident.status, "status")
        );

        row.append(
            severity,
            status,
            createCell(incident.riskScore)
        );

        body.appendChild(row);
    });
}

function renderAllIncidents() {
    const body = document.getElementById("allIncidentsTable");

    if (!body) return;

    body.replaceChildren();

    const search = (
        document.getElementById("incidentSearch")?.value || ""
    ).trim().toLowerCase();

    const severityFilter = (
        document.getElementById("severityFilter")?.value || "ALL"
    ).toUpperCase();

    const statusFilter = (
        document.getElementById("statusFilter")?.value || "ALL"
    ).toUpperCase();

    const filtered = incidentsData.filter(incident => {
        const values = [
            formatIncidentId(incident.id),
            incident.id,
            incident.title,
            incident.username,
            incident.hostname
        ];

        const matchesSearch = values.some(value =>
            String(value ?? "").toLowerCase().includes(search)
        );

        const matchesSeverity =
            severityFilter === "ALL" ||
            incident.severity === severityFilter;

        const matchesStatus =
            statusFilter === "ALL" ||
            incident.status === statusFilter;

        return matchesSearch && matchesSeverity && matchesStatus;
    });

    if (!filtered.length) {
        const row = document.createElement("tr");
        const cell = createCell("No matching incidents found.");

        cell.colSpan = 8;

        row.appendChild(cell);
        body.appendChild(row);

        return;
    }

    filtered.forEach(incident => {
        const row = document.createElement("tr");

        row.append(
            createCell(formatIncidentId(incident.id)),
            createCell(incident.title),
            createCell(incident.username),
            createCell(incident.hostname)
        );

        const severity = document.createElement("td");
        severity.appendChild(
            createBadge(incident.severity, "severity")
        );

        const status = document.createElement("td");
        status.appendChild(
            createBadge(incident.status, "status")
        );

        row.append(
            severity,
            status,
            createCell(incident.riskScore)
        );

        const action = document.createElement("td");

        const view = document.createElement("button");
        view.type = "button";
        view.className = "view-incident-btn";
        view.textContent = "View";

        view.addEventListener("click", () => {
            showIncidentDetails(incident.id);
        });

        action.appendChild(view);
        row.appendChild(action);

        body.appendChild(row);
    });
}

function renderInvestigations() {
    const body = document.getElementById("investigationsTable");
    if (!body) return;

    body.replaceChildren();

    if (!incidentsData.length) {
        const row = document.createElement("tr");
        const cell = createCell("No incidents available for investigation.");
        cell.colSpan = 7;
        row.appendChild(cell);
        body.appendChild(row);
        return;
    }

    incidentsData.forEach(incident => {
        const row = document.createElement("tr");

        row.append(
            createCell(formatIncidentId(incident.id)),
            createCell(incident.title),
            createCell(incident.username)
        );

        const severity = document.createElement("td");
        severity.appendChild(createBadge(incident.severity, "severity"));

        const status = document.createElement("td");
        status.appendChild(createBadge(incident.status, "status"));

        row.append(
            severity,
            status,
            createCell(incident.riskScore)
        );

        const action = document.createElement("td");
        const button = document.createElement("button");

        button.type = "button";
        button.className = "view-incident-btn";

        if (incident.status === "INVESTIGATING") {
            button.textContent = "Continue";
        } else if (
            incident.status === "RESOLVED" ||
            incident.status === "CLOSED"
        ) {
            button.textContent = "View";
        } else {
            button.textContent = "Investigate";
        }

        button.addEventListener("click", () => {
            showIncidentDetails(incident.id);
        });

        action.appendChild(button);
        row.appendChild(action);
        body.appendChild(row);
    });
}

function initializeIncidentFilters() {
    document.getElementById("incidentSearch")
        ?.addEventListener("input", renderAllIncidents);

    document.getElementById("severityFilter")
        ?.addEventListener("change", renderAllIncidents);

    document.getElementById("statusFilter")
        ?.addEventListener("change", renderAllIncidents);
}


async function loadEvidence() {
    const body = document.getElementById("evidenceTable");
    if (!body) return;

    body.replaceChildren();

    if (!incidentsData.length) {
        const row = document.createElement("tr");
        const cell = createCell("No incidents available.");
        cell.colSpan = 8;
        row.appendChild(cell);
        body.appendChild(row);
        return;
    }

    const results = await Promise.allSettled(
        incidentsData.map(incident =>
            apiRequest(`/incidents/${incident.id}/evidence`)
                .then(evidence => ({
                    incidentId: incident.id,
                    evidence
                }))
        )
    );

    const evidenceRecords = [];
    let failedRequests = 0;

    results.forEach(result => {
        if (result.status === "fulfilled") {
            const { incidentId, evidence } = result.value;

            if (Array.isArray(evidence)) {
                evidence.forEach(item => {
                    evidenceRecords.push({
                        ...item,
                        incidentId: item.incidentId ?? incidentId
                    });
                });
            }
        } else {
            failedRequests++;
            console.error(
                "Unable to load incident evidence:",
                result.reason
            );
        }
    });

    body.replaceChildren();

    if (!evidenceRecords.length) {
        const row = document.createElement("tr");
        const cell = createCell(
            failedRequests
                ? "Unable to retrieve evidence. Please refresh and try again."
                : "No evidence records available."
        );
        cell.colSpan = 8;
        row.appendChild(cell);
        body.appendChild(row);
        return;
    }

    evidenceRecords.sort(
        (a, b) =>
            new Date(b.eventTimestamp || 0) -
            new Date(a.eventTimestamp || 0)
    );

    evidenceRecords.forEach(evidence => {
        const row = document.createElement("tr");

        const eventTime = evidence.eventTimestamp
            ? new Date(evidence.eventTimestamp).toLocaleString("en-IN")
            : "N/A";

        row.append(
            createCell(evidence.evidenceId),
            createCell(formatIncidentId(evidence.incidentId)),
            createCell(evidence.username),
            createCell(evidence.hostname),
            createCell(evidence.objectName),
            createCell(evidence.processName),
            createCell(evidence.accessType),
            createCell(eventTime)
        );

        body.appendChild(row);
    });
}

function initializeSplunkEvents() {
    document.getElementById("refreshSplunkEvents")
        ?.addEventListener("click", loadSplunkEvents);
}

async function loadSplunkEvents() {
    const table = document.getElementById("splunkEventsTable");
    const info = document.getElementById("splunkEventInfo");
    const button = document.getElementById("refreshSplunkEvents");

    if (!table) return;

    table.replaceChildren();

    const loadingRow = document.createElement("tr");
    const loadingCell = createCell("Loading Splunk security events...");
    loadingCell.colSpan = 8;
    loadingRow.appendChild(loadingCell);
    table.appendChild(loadingRow);

    if (button) {
        button.disabled = true;
        button.textContent = "Loading...";
    }

    if (info) {
        info.textContent = "Retrieving parsed events from Splunk integration...";
    }

    try {
        const events = await apiRequest("/splunk/parsed-events?limit=100");

        const eventRecords = Array.isArray(events) ? events : [];

        setText("splunkTotalEvents", eventRecords.length);

        const uniqueUsers = new Set(
            eventRecords
                .map(event => event.username)
                .filter(Boolean)
        );

        setText("splunkUniqueUsers", uniqueUsers.size);

        const fileAccessCount = eventRecords.filter(
            event => String(event.eventId) === "4663"
        ).length;

        setText("splunkFileAccess", fileAccessCount);

        renderSplunkEvents(eventRecords);

        if (info) {
            info.textContent =
                `Successfully retrieved ${eventRecords.length} parsed events.`;
        }

    } catch (error) {
        console.error("Splunk event loading failed:", error);

        table.replaceChildren();

        const row = document.createElement("tr");
        const cell = createCell(
            `Unable to load Splunk events: ${error.message}`
        );

        cell.colSpan = 8;
        row.appendChild(cell);
        table.appendChild(row);

        setText("splunkTotalEvents", "--");
        setText("splunkUniqueUsers", "--");
        setText("splunkFileAccess", "--");

        if (info) {
            info.textContent = "Splunk event retrieval failed.";
        }

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Refresh Events";
        }
    }
}

function renderSplunkEvents(events) {
    const table = document.getElementById("splunkEventsTable");

    if (!table) return;

    table.replaceChildren();

    if (!events.length) {
        const row = document.createElement("tr");
        const cell = createCell("No parsed security events returned.");
        cell.colSpan = 8;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    events.forEach(event => {
        const row = document.createElement("tr");

        row.append(
            createCell(event.username),
            createCell(event.hostname),
            createCell(event.eventId),
            createCell(event.eventRecordId),
            createCell(event.objectName),
            createCell(event.processName),
            createCell(event.accessType),
            createCell(formatDate(event.eventTimestamp))
        );

        table.appendChild(row);
    });
}

function updateIncidentCharts() {
    if (typeof Chart === "undefined") return;

    const trendCanvas = document.getElementById("incidentTrendChart");
    const severityCanvas = document.getElementById("severityChart");

    if (trendCanvas) {
        incidentTrendChart?.destroy();

        const labels = [];
        const counts = [];

        for (let i = 6; i >= 0; i--) {
            const date = new Date();

            date.setDate(date.getDate() - i);

            const start = new Date(date);
            start.setHours(0, 0, 0, 0);

            const end = new Date(date);
            end.setHours(23, 59, 59, 999);

            labels.push(
                date.toLocaleDateString("en-IN", {
                    day: "2-digit",
                    month: "short"
                })
            );

            counts.push(
                incidentsData.filter(item => {
                    const created = new Date(item.createdAt);

                    return created >= start && created <= end;
                }).length
            );
        }

        incidentTrendChart = new Chart(trendCanvas, {
            type: "line",

            data: {
                labels,

                datasets: [{
                    label: "Incidents",
                    data: counts,
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56, 189, 248, 0.12)",
                    fill: true,
                    tension: 0.4
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                plugins: {
                    legend: {
                        labels: { color: "#cbd5e1" }
                    }
                },

                scales: {
                    x: {
                        ticks: { color: "#94a3b8" },
                        grid: {
                            color: "rgba(148,163,184,0.08)"
                        }
                    },

                    y: {
                        beginAtZero: true,

                        ticks: {
                            color: "#94a3b8",
                            precision: 0
                        },

                        grid: {
                            color: "rgba(148,163,184,0.08)"
                        }
                    }
                }
            }
        });
    }

    if (severityCanvas) {
        severityChart?.destroy();

        const labels = [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW"
        ];

        const counts = labels.map(level =>
            incidentsData.filter(x => x.severity === level).length
        );

        severityChart = new Chart(severityCanvas, {
            type: "doughnut",

            data: {
                labels,

                datasets: [{
                    data: counts,

                    backgroundColor: [
                        "#ef4444",
                        "#f97316",
                        "#eab308",
                        "#22c55e"
                    ],

                    borderColor: "#0c1b2b",
                    borderWidth: 3
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                plugins: {
                    legend: {
                        position: "bottom",

                        labels: {
                            color: "#cbd5e1",
                            padding: 16
                        }
                    }
                }
            }
        });
    }
}

async function showIncidentDetails(id) {
    try {
        const investigation = await apiRequest(
            `/incidents/${id}/investigation`
        );

        const incident = investigation.incident;

        if (!incident) {
            throw new Error(
                "Incident details were not returned by the server."
            );
        }

        let dialog = document.getElementById("incidentDetailsDialog");

        if (!dialog) {
            dialog = document.createElement("dialog");

            dialog.id = "incidentDetailsDialog";
            dialog.className = "incident-dialog";

            document.body.appendChild(dialog);
        }

        dialog.replaceChildren();

        const header = document.createElement("div");
        header.className = "incident-dialog-header";

        const heading = document.createElement("h2");
        heading.textContent =
            `${formatIncidentId(incident.id)} Investigation`;

        const closeButton = document.createElement("button");
        closeButton.type = "button";
        closeButton.textContent = "Close";

        closeButton.addEventListener("click", () => {
            dialog.close();
        });

        header.append(heading, closeButton);
        dialog.appendChild(header);

        const overview = document.createElement("section");
        overview.className = "investigation-section";

        const overviewTitle = document.createElement("h3");
        overviewTitle.textContent = "Incident Overview";

        overview.appendChild(overviewTitle);

        const fields = [
            ["Title", incident.title],
            ["Description", incident.description],
            ["Employee", incident.username],
            ["Hostname", incident.hostname],
            ["Severity", incident.severity],
            ["Status", incident.status],
            ["Risk Score", incident.riskScore],
            ["Created At", formatDate(incident.createdAt)],
            ["Updated At", formatDate(incident.updatedAt)]
        ];

        fields.forEach(([label, value]) => {
            const item = document.createElement("p");

            const strong = document.createElement("strong");
            strong.textContent = `${label}: `;

            item.append(
                strong,
                document.createTextNode(value ?? "N/A")
            );

            overview.appendChild(item);
        });

        dialog.appendChild(overview);

        renderInvestigationRecords(
            dialog,
            "Security Evidence",
            investigation.evidence,
            [
                ["Evidence ID", "evidenceId"],
                ["Security Event ID", "securityEventId"],
                ["Employee", "username"],
                ["Hostname", "hostname"],
                ["Event Type", "eventType"],
                ["Event Record ID", "eventRecordId"],
                ["File / Object", "objectName"],
                ["Process", "processName"],
                ["Access Type", "accessType"],
                ["Event Time", "eventTimestamp"],
                ["Evidence Type", "evidenceType"],
                ["Description", "description"],
                ["Collected At", "collectedAt"]
            ]
        );

        renderInvestigationRecords(
            dialog,
            "Investigation Notes",
            investigation.investigationNotes,
            [
                ["Note ID", "noteId"],
                ["Note", "note"],
                ["Created By", "createdBy"],
                ["Created At", "createdAt"]
            ]
        );

        renderInvestigationRecords(
            dialog,
            "Assignment History",
            investigation.assignmentHistory,
            [
                ["Assignment ID", "assignmentId"],
                ["Assigned To", "assignedTo"],
                ["Assigned By", "assignedBy"],
                ["Assignment Note", "assignmentNote"],
                ["Assigned At", "assignedAt"]
            ]
        );

        renderInvestigationRecords(
            dialog,
            "Status History",
            investigation.statusHistory,
            [
                ["History ID", "historyId"],
                ["Previous Status", "previousStatus"],
                ["New Status", "newStatus"],
                ["Changed By", "changedBy"],
                ["Action", "action"],
                ["Changed At", "changedAt"]
            ]
        );

        renderNoteForm(dialog, incident);
        renderAssignmentForm(dialog, incident);

        const actions = document.createElement("section");
        actions.className = "investigation-section";

        const actionsTitle = document.createElement("h3");
        actionsTitle.textContent = "Incident Actions";

        actions.appendChild(actionsTitle);
        dialog.appendChild(actions);

        renderStatusActions(actions, incident);

        if (!dialog.open) {
            dialog.showModal();
        }

    } catch (error) {
        alert(error.message);
    }
}

function formatDate(value) {
    if (!value) return "N/A";

    const date = new Date(value);

    return Number.isNaN(date.getTime())
        ? value
        : date.toLocaleString("en-IN");
}


function renderInvestigationRecords(dialog, title, records, fields) {
    const section = document.createElement("section");
    section.className = "investigation-section";

    const heading = document.createElement("h3");
    heading.textContent =
        `${title} (${Array.isArray(records) ? records.length : 0})`;

    section.appendChild(heading);

    if (!Array.isArray(records) || records.length === 0) {
        const empty = document.createElement("p");
        empty.className = "empty-records";
        empty.textContent = `No ${title.toLowerCase()} available.`;

        section.appendChild(empty);
        dialog.appendChild(section);
        return;
    }

    records.forEach(record => {
        const card = document.createElement("div");
        card.className = "investigation-record";

        fields.forEach(([label, property]) => {
            const item = document.createElement("p");
            const strong = document.createElement("strong");
            const rawValue = record[property];

            const value =
                property.toLowerCase().includes("timestamp") ||
                property.toLowerCase().endsWith("at")
                    ? formatDate(rawValue)
                    : rawValue ?? "N/A";

            strong.textContent = `${label}: `;

            item.append(
                strong,
                document.createTextNode(String(value))
            );

            card.appendChild(item);
        });
        if (record.networkDetails) {
            const network = record.networkDetails;

            const networkHeading = document.createElement("h4");
            networkHeading.textContent = "Network Connection Details";
            card.appendChild(networkHeading);

            const networkFields = [
                ["Source IP", network.sourceIp],
                ["Source Port", network.sourcePort],
                ["Destination IP", network.destinationIp],
                ["Destination Port", network.destinationPort],
                ["Protocol", network.protocol],
                ["Service", network.service],
                ["Duration (seconds)", network.durationSeconds],
                ["Bytes Sent", network.bytesSent],
                ["Bytes Received", network.bytesReceived],
                ["Connection State", network.connectionState]
            ];

            networkFields.forEach(([label, value]) => {
                const item = document.createElement("p");
                const strong = document.createElement("strong");

                strong.textContent = `${label}: `;

                item.append(
                    strong,
                    document.createTextNode(String(value ?? "N/A"))
                );

                card.appendChild(item);
            });
        }

        section.appendChild(card);
    });

    dialog.appendChild(section);
}


function renderNoteForm(dialog, incident) {
    const section = document.createElement("section");
    section.className = "investigation-section";

    const heading = document.createElement("h3");
    heading.textContent = "Add Investigation Note";

    const form = document.createElement("form");
    form.className = "form-group";

    const textarea = document.createElement("textarea");

    textarea.placeholder = "Enter your investigation findings...";
    textarea.maxLength = 5000;
    textarea.required = true;
    textarea.rows = 4;

    const button = document.createElement("button");

    button.type = "submit";
    button.className = "view-incident-btn";
    button.textContent = "Add Note";

    form.append(textarea, button);
    section.append(heading, form);

    dialog.appendChild(section);

    form.addEventListener("submit", async event => {
        event.preventDefault();

        const note = textarea.value.trim();

        if (!note) {
            alert("Please enter an investigation note.");
            return;
        }

        button.disabled = true;
        button.textContent = "Saving...";

        try {
            await apiRequest(
                `/incidents/${incident.id}/notes`,
                {
                    method: "POST",

                    body: JSON.stringify({
                        note: note,
                        createdBy: currentUsername
                    })
                }
            );

            await loadIncidents();

            await showIncidentDetails(incident.id);

        } catch (error) {
            alert(error.message || "Unable to add investigation note.");

            button.disabled = false;
            button.textContent = "Add Note";
        }
    });
}

function renderAssignmentForm(dialog, incident) {
    if (currentRole !== "SUPERVISOR") {
        return;
    }

    const section = document.createElement("section");
    section.className = "investigation-section";

    const heading = document.createElement("h3");
    heading.textContent = "Assign Incident";

    const form = document.createElement("form");
    form.className = "form-group";

    const analystInput = document.createElement("input");

    analystInput.type = "text";
    analystInput.placeholder = "Enter analyst username";
    analystInput.maxLength = 100;
    analystInput.required = true;

    const noteInput = document.createElement("textarea");

    noteInput.placeholder = "Assignment instructions (optional)";
    noteInput.maxLength = 1000;
    noteInput.rows = 3;

    const button = document.createElement("button");

    button.type = "submit";
    button.className = "view-incident-btn";
    button.textContent = "Assign Incident";

    form.append(
        analystInput,
        noteInput,
        button
    );

    section.append(heading, form);
    dialog.appendChild(section);

    form.addEventListener("submit", async event => {
        event.preventDefault();

        const assignedTo = analystInput.value.trim();

        if (!assignedTo) {
            alert("Enter the analyst username.");
            return;
        }

        button.disabled = true;
        button.textContent = "Assigning...";

        try {
            await apiRequest(
                `/incidents/${incident.id}/assignments`,
                {
                    method: "POST",

                    body: JSON.stringify({
                        assignedTo: assignedTo,
                        assignedBy: currentUsername,
                        assignmentNote: noteInput.value.trim()
                    })
                }
            );

            await loadIncidents();

            await showIncidentDetails(incident.id);

        } catch (error) {
            alert(error.message || "Unable to assign incident.");

            button.disabled = false;
            button.textContent = "Assign Incident";
        }
    });
}

function renderStatusActions(section, incident) {
    const current = document.createElement("p");

    current.textContent = `Current status: ${incident.status}`;

    section.appendChild(current);

    const select = document.createElement("select");
    select.id = "incidentStatusSelect";

    const statuses = currentRole === "SUPERVISOR"
        ? ["OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"]
        : ["INVESTIGATING"];

    statuses.forEach(status => {
        const option = document.createElement("option");

        option.value = status;
        option.textContent = status;
        option.selected = status === incident.status;

        select.appendChild(option);
    });

    const button = document.createElement("button");

    button.type = "button";
    button.className = "view-incident-btn";
    button.textContent = "Update Status";

    button.addEventListener("click", async () => {
        const newStatus = select.value;

        if (newStatus === incident.status) {
            alert("The incident already has this status.");
            return;
        }

        try {
            button.disabled = true;

            await apiRequest(
                `/incidents/${incident.id}/status?status=${encodeURIComponent(newStatus)}`,
                { method: "PATCH" }
            );

            await loadIncidents();

            await showIncidentDetails(incident.id);

        } catch (error) {
            alert(error.message);

        } finally {
            button.disabled = false;
        }
    });

    section.append(select, button);
}

function initializeNavigation() {
    document.querySelectorAll(".nav-item").forEach(item => {
        item.addEventListener("click", event => {
            event.preventDefault();

            const page = item.dataset.page;

            if (!page) {
                alert("This section is not available yet.");
                return;
            }

            showPage(page);
        });
    });
}

function showPage(page) {
    const pages = {
        dashboard: document.querySelector(".main-content > .dashboard-content"),
        incidents: document.getElementById("incidentsPage"),
        uba: document.getElementById("ubaPage"),
        investigations: document.getElementById("investigationsPage"),
        evidence: document.getElementById("evidencePage"),
        splunkEvents: document.getElementById("splunkEventsPage"),
        reports: document.getElementById("reportsPage"),
        auditLogs: document.getElementById("auditLogsPage"),
        userManagement: document.getElementById("userManagementPage"),
        networkMonitoring: document.getElementById("networkMonitoringPage")
    };

    Object.entries(pages).forEach(([name, element]) => {
        if (element) {
            element.hidden = name !== page;
        }
    });

    document.querySelectorAll(".nav-item").forEach(item => {
        item.classList.toggle("active", item.dataset.page === page);
    });

    const titles = {
        dashboard: "SOC Dashboard",
        incidents: "Incident Management",
        uba: "User Behavior Analytics",
        investigations: "Incident Investigations",
        evidence: "Security Evidence",
        splunkEvents: "Splunk Security Events",
        reports: "Security Reports",
        auditLogs: "Audit Logs",
        userManagement: "User Management",
        networkMonitoring: "Network Monitoring"
    };

    const title = document.querySelector(".top-header h1");

    if (title) {
        title.textContent = titles[page] || "SOC Dashboard";
    }

    if (page === "investigations") {
        renderInvestigations();
    }

    if (page === "evidence") {
        loadEvidence();
    }

    if (page === "uba") {
        loadUBA();
    }

    if (page === "splunkEvents") {
        loadSplunkEvents();
    }
    if (page === "networkMonitoring") {
        loadNetworkEvents();
    }

    if (page === "reports") {
        generateReport();
    }

    if (page === "auditLogs") {
        loadAuditLogs();
    }

    if (page === "userManagement") {
        if (currentRole !== "SUPERVISOR") {
            showPage("dashboard");
            alert("Only supervisors can access User Management.");
            return;
        }

        loadUsers();
    }
}

function initializeLogout() {
    document.getElementById("logoutButton")
        ?.addEventListener("click", logout);
}

function logout() {
    sessionStorage.removeItem("dls_access_token");
    sessionStorage.removeItem("dls_user_role");
    sessionStorage.removeItem("dls_username");

    accessToken = null;
    currentRole = null;
    currentUsername = null;
    incidentsData = [];
    auditRecords = [];
    filteredReportData = [];

    incidentTrendChart?.destroy();
    severityChart?.destroy();
    reportSeverityChart?.destroy();
    reportTrendChart?.destroy();

    incidentTrendChart = null;
    severityChart = null;
    reportSeverityChart = null;
    reportTrendChart = null;

    const dialog = document.getElementById("incidentDetailsDialog");

    if (dialog?.open) {
        dialog.close();
    }

    const loginScreen = document.getElementById("loginScreen");
    const dashboard = document.getElementById("dashboardApp");

    if (loginScreen) loginScreen.hidden = false;
    if (dashboard) dashboard.hidden = true;

    document.getElementById("loginForm")?.reset();

    const error = document.getElementById("loginError");

    if (error) {
        error.hidden = true;
        error.textContent = "";
    }

    [
        "totalIncidents",
        "criticalIncidents",
        "highRisk",
        "openInvestigations",
        "resolvedIncidents",
        "pageTotalIncidents",
        "pageCriticalIncidents",
        "pageHighIncidents",
        "pageOpenIncidents",
        "pageResolvedIncidents",
        "reportTotalIncidents",
        "reportCriticalIncidents",
        "reportOpenIncidents",
        "reportResolvedIncidents",
        "reportResultCount",
        "auditTotalActivities",
        "auditStatusChanges",
        "auditInvestigationNotes",
        "auditAssignments",
        "auditResultCount",
        "splunkTotalEvents",
        "splunkUniqueUsers",
        "splunkFileAccess",
        "ubaEventsEvaluated",
        "ubaUsersEvaluated",
        "ubaFindingsCount",
        "ubaHighFindings",
        "ubaMediumFindings"
    ].forEach(id => setText(id, "--"));

    [
        "incidentTableBody",
        "allIncidentsTable",
        "investigationsTable",
        "evidenceTable",
        "splunkEventsTable",
        "reportTableBody",
        "auditLogsTable",
        "ubaFindingsTable"
    ].forEach(id => {
        document.getElementById(id)?.replaceChildren();
    });

    const search = document.getElementById("incidentSearch");
    const severity = document.getElementById("severityFilter");
    const status = document.getElementById("statusFilter");

    if (search) search.value = "";
    if (severity) severity.value = "ALL";
    if (status) status.value = "ALL";

    const reportStartDate = document.getElementById("reportStartDate");
    const reportEndDate = document.getElementById("reportEndDate");
    const reportSeverity = document.getElementById("reportSeverity");
    const reportStatus = document.getElementById("reportStatus");

    if (reportStartDate) reportStartDate.value = "";
    if (reportEndDate) reportEndDate.value = "";
    if (reportSeverity) reportSeverity.value = "ALL";
    if (reportStatus) reportStatus.value = "ALL";

    const auditSearch = document.getElementById("auditSearch");
    const auditActivityType = document.getElementById("auditActivityType");
    const auditUserFilter = document.getElementById("auditUserFilter");

    if (auditSearch) auditSearch.value = "";
    if (auditActivityType) auditActivityType.value = "ALL";
    if (auditUserFilter) auditUserFilter.value = "";
    const ubaWindow = document.getElementById("ubaWindow");
    if (ubaWindow) ubaWindow.value = "all";
    showPage("dashboard");
}


function initializeUBA() {

    const windowSelect = document.getElementById("ubaWindow");

    const runButton = document.getElementById("runUbaButton");

    if (windowSelect) {
        windowSelect.value = "all";
    }

    runButton?.addEventListener("click", loadUBA);
}


async function loadUBA() {
    const windowSelect = document.getElementById("ubaWindow");
    const button = document.getElementById("runUbaButton");
    const table = document.getElementById("ubaFindingsTable");
    const info = document.getElementById("ubaAnalysisInfo");
    const details = document.getElementById("ubaFindingDetails");
    if (!table) return;
    const selectedWindow = windowSelect?.value || "all";
    const isAllTime = selectedWindow === "all";
    let endpoint;
    let periodLabel;
    if (isAllTime) {
        endpoint = "/detections/user-behavior?allTime=true";
        periodLabel = "all stored history";
    } else {
        const windowMinutes = Number(selectedWindow);
        if (
            !Number.isInteger(windowMinutes) ||
            windowMinutes < 1 ||
            windowMinutes > 43200
        ) {
            if (info) {
                info.textContent = "Select a valid analysis window.";
            }

            return;
        }
        endpoint =
            `/detections/user-behavior?windowMinutes=${windowMinutes}`;

        const periodLabels = {
            10: "last 10 minutes",
            60: "last 1 hour",
            360: "last 6 hours",
            1440: "last 24 hours",
            43200: "last 30 days"
        };
        periodLabel =
            periodLabels[windowMinutes] ||
            `last ${windowMinutes} minutes`;
    }
    table.replaceChildren();
    if (details) {
        details.replaceChildren();
    }
    const loadingRow = document.createElement("tr");
    const loadingCell =
        createCell("Analyzing user behavior...");
    loadingCell.colSpan = 8;
    loadingRow.appendChild(loadingCell);
    table.appendChild(loadingRow);
    if (button) {
        button.disabled = true;
        button.textContent = "Analyzing...";
    }
    if (info) {
        info.textContent =
            "Retrieving behavioral detection results...";
    }
    try {
        const response = await apiRequest(endpoint);
        const findings = Array.isArray(response.findings)
            ? response.findings
            : [];
        const highFindings = findings.filter(
            finding => finding.severity === "HIGH"
        ).length;
        const mediumFindings = findings.filter(
            finding => finding.severity === "MEDIUM"
        ).length;
        setText(
            "ubaEventsEvaluated",
            response.eventsEvaluated ?? 0
        );
        setText(
            "ubaUsersEvaluated",
            response.usersEvaluated ?? 0
        );
        setText(
            "ubaFindingsCount",
            response.findingsCount ?? findings.length
        );
        setText("ubaHighFindings", highFindings);
        setText("ubaMediumFindings", mediumFindings);
        renderUBAFindings(findings);
        if (info) {
            info.textContent =
                `Analysis completed. Evaluated ` +
                `${response.eventsEvaluated ?? 0} events ` +
                `across ${response.usersEvaluated ?? 0} users. ` +
                `${findings.length} findings detected in ${periodLabel}.`;
        }
    } catch (error) {
        console.error("UBA analysis failed:", error);
        table.replaceChildren();
        const errorRow = document.createElement("tr");
        const errorCell = createCell(
            error.message || "Unable to load UBA findings."
        );
        errorCell.colSpan = 8;
        errorRow.appendChild(errorCell);
        table.appendChild(errorRow);
        if (info) {
            info.textContent =
                "UBA analysis failed. Check the backend connection and try again.";
        }
    } finally {
        if (button) {

            button.disabled = false;

            button.textContent = "Run Analysis";
        }
    }
}


function renderUBAFindings(findings) {
    const table = document.getElementById("ubaFindingsTable");
    const details = document.getElementById("ubaFindingDetails");

    if (!table) return;

    table.replaceChildren();

    if (!findings.length) {
        const row = document.createElement("tr");
        const cell = createCell("No unusual behavior detected in this analysis window.");
        cell.colSpan = 8;
        row.appendChild(cell);
        table.appendChild(row);

        if (details) {
            details.textContent = "There are no findings to investigate.";
        }

        return;
    }

    findings.forEach((finding, index) => {
        const row = document.createElement("tr");

        row.append(
            createCell(finding.ruleId),
            createCell(finding.ruleName),
            createCell(finding.username),
            createCell(finding.hostname)
        );

        const severityCell = document.createElement("td");
        severityCell.appendChild(
            createBadge(finding.severity, "severity")
        );

        row.append(
            severityCell,
            createCell(finding.totalFileAccesses),
            createCell(finding.uniqueFilesAccessed),
            createCell(finding.afterHoursAccesses)
        );

        row.tabIndex = 0;
        row.style.cursor = "pointer";

        row.addEventListener("click", () => {
            showUBAFindingDetails(finding);
        });

        row.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                showUBAFindingDetails(finding);
            }
        });

        table.appendChild(row);

        if (index === 0) {
            showUBAFindingDetails(finding);
        }
    });
}

function showUBAFindingDetails(finding) {
    const container = document.getElementById("ubaFindingDetails");

    if (!container) return;

    container.replaceChildren();

    const fields = [
        ["Rule ID", finding.ruleId],
        ["Detection Rule", finding.ruleName],
        ["Employee", finding.username],
        ["Hostname", finding.hostname],
        ["Severity", finding.severity],
        ["Total File Accesses", finding.totalFileAccesses],
        ["Unique Files Accessed", finding.uniqueFilesAccessed],
        ["After-Hours Accesses", finding.afterHoursAccesses],
        ["Requires Investigation", finding.requiresInvestigation ? "Yes" : "No"]
    ];

    fields.forEach(([label, value]) => {
        const paragraph = document.createElement("p");
        const strong = document.createElement("strong");

        strong.textContent = `${label}: `;

        paragraph.append(
            strong,
            document.createTextNode(String(value ?? "N/A"))
        );

        container.appendChild(paragraph);
    });

    const explanation = document.createElement("p");
    const explanationTitle = document.createElement("strong");

    explanationTitle.textContent = "Detection Explanation: ";

    explanation.append(
        explanationTitle,
        document.createTextNode(finding.explanation || "No explanation provided.")
    );

    container.appendChild(explanation);

    const eventHeading = document.createElement("h4");
    eventHeading.textContent = "Related Security Event IDs";

    container.appendChild(eventHeading);

    const eventList = document.createElement("p");

    const eventIds = Array.isArray(finding.relatedEventIds)
        ? finding.relatedEventIds
        : [];

    eventList.textContent = eventIds.length
        ? eventIds.join(", ")
        : "No related event IDs.";

    container.appendChild(eventList);
}

let filteredReportData = [];

function initializeReports() {

    document.getElementById("generateReportBtn")
        ?.addEventListener("click", generateReport);

    document.getElementById("exportReportBtn")
        ?.addEventListener("click", exportReportCSV);

    document.getElementById("printReportBtn")
        ?.addEventListener("click", printReport);
}

function generateReport() {

    const startDateValue =
        document.getElementById("reportStartDate")?.value;

    const endDateValue =
        document.getElementById("reportEndDate")?.value;

    const severity =
        document.getElementById("reportSeverity")?.value || "ALL";

    const status =
        document.getElementById("reportStatus")?.value || "ALL";

    const table = document.getElementById("reportTableBody");

    if (!table) return;

    if (startDateValue && endDateValue &&
        startDateValue > endDateValue) {

        alert("Start date cannot be later than end date.");
        return;
    }

    filteredReportData = incidentsData.filter(incident => {

        const createdDate = incident.createdAt
            ? new Date(incident.createdAt)
            : null;

        let matchesDate = true;

        if (startDateValue) {
            const startDate = new Date(
                `${startDateValue}T00:00:00`
            );

            matchesDate =
                matchesDate &&
                createdDate &&
                createdDate >= startDate;
        }

        if (endDateValue) {
            const endDate = new Date(
                `${endDateValue}T23:59:59.999`
            );

            matchesDate =
                matchesDate &&
                createdDate &&
                createdDate <= endDate;
        }

        const matchesSeverity =
            severity === "ALL" ||
            incident.severity === severity;

        const matchesStatus =
            status === "ALL" ||
            incident.status === status;

        return matchesDate &&
            matchesSeverity &&
            matchesStatus;
    });

    updateReportMetrics(filteredReportData);

    renderReportTable(filteredReportData);

    updateReportCharts(filteredReportData);
}

function updateReportMetrics(records) {

    const total = records.length;

    const critical = records.filter(
        incident => incident.severity === "CRITICAL"
    ).length;

    const open = records.filter(
        incident => incident.status === "OPEN"
    ).length;

    const resolved = records.filter(
        incident => incident.status === "RESOLVED"
    ).length;

    setText("reportTotalIncidents", total);
    setText("reportCriticalIncidents", critical);
    setText("reportOpenIncidents", open);
    setText("reportResolvedIncidents", resolved);

    setText(
        "reportResultCount",
        `${total} records`
    );
}

function renderReportTable(records) {

    const table = document.getElementById("reportTableBody");

    if (!table) return;

    table.replaceChildren();

    if (!records.length) {

        const row = document.createElement("tr");

        const cell = createCell(
            "No incidents match the selected filters."
        );

        cell.colSpan = 8;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    const sortedRecords = [...records].sort(
        (a, b) =>
            new Date(b.createdAt) - new Date(a.createdAt)
    );

    sortedRecords.forEach(incident => {

        const row = document.createElement("tr");

        row.append(
            createCell(formatIncidentId(incident.id)),
            createCell(incident.title),
            createCell(incident.username),
            createCell(incident.hostname)
        );

        const severityCell = document.createElement("td");

        severityCell.appendChild(
            createBadge(incident.severity, "severity")
        );

        const statusCell = document.createElement("td");

        statusCell.appendChild(
            createBadge(incident.status, "status")
        );

        row.append(
            severityCell,
            statusCell,
            createCell(incident.riskScore),
            createCell(formatDate(incident.createdAt))
        );

        table.appendChild(row);
    });
}

function exportReportCSV() {

    if (!filteredReportData.length) {

        alert("No report records available to export.");
        return;
    }

    const headers = [
        "Incident ID",
        "Title",
        "Employee",
        "Hostname",
        "Severity",
        "Status",
        "Risk Score",
        "Created At"
    ];

    const rows = filteredReportData.map(incident => [

        formatIncidentId(incident.id),
        incident.title,
        incident.username,
        incident.hostname,
        incident.severity,
        incident.status,
        incident.riskScore,
        incident.createdAt

    ]);

    function escapeCSV(value) {

        const text = String(value ?? "");

        return `"${text.replace(/"/g, '""')}"`;
    }

    const csvContent = [
        headers.map(escapeCSV).join(","),
        ...rows.map(row =>
            row.map(escapeCSV).join(",")
        )
    ].join("\r\n");

    const blob = new Blob(
        ["\uFEFF" + csvContent],
        {
            type: "text/csv;charset=utf-8;"
        }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download =
        `DataLeak-Sentinel-Report-${new Date()
            .toISOString()
            .slice(0, 10)}.csv`;

    document.body.appendChild(link);

    link.click();

    link.remove();

    URL.revokeObjectURL(url);
}

function printReport() {

    if (!filteredReportData.length) {

        alert("Generate a report before printing.");
        return;
    }

    window.print();
}

function updateReportCharts(records) {

    if (typeof Chart === "undefined") {
        console.error("Chart.js is not available.");
        return;
    }

    const severityCanvas =
        document.getElementById("reportSeverityChart");

    const trendCanvas =
        document.getElementById("reportTrendChart");

    if (!severityCanvas || !trendCanvas) return;

    const severityLabels = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW"
    ];

    const severityCounts = severityLabels.map(level =>
        records.filter(
            incident => incident.severity === level
        ).length
    );

    reportSeverityChart?.destroy();

    reportSeverityChart = new Chart(severityCanvas, {

        type: "doughnut",

        data: {
            labels: severityLabels,

            datasets: [{
                data: severityCounts,

                backgroundColor: [
                    "#ef4444",
                    "#f97316",
                    "#eab308",
                    "#22c55e"
                ],

                borderColor: "#0c1b2b",
                borderWidth: 3
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    position: "bottom",

                    labels: {
                        color: "#cbd5e1",
                        padding: 18
                    }
                }
            }
        }
    });

    const dateCounts = {};

    records.forEach(incident => {

        if (!incident.createdAt) return;

        const date = new Date(incident.createdAt);

        if (Number.isNaN(date.getTime())) return;

        const dateKey = date.toLocaleDateString("en-CA");

        dateCounts[dateKey] =
            (dateCounts[dateKey] || 0) + 1;
    });

    const sortedDates = Object.keys(dateCounts).sort();

    const trendLabels = sortedDates.map(date =>
        new Date(`${date}T00:00:00`).toLocaleDateString(
            "en-IN",
            {
                day: "2-digit",
                month: "short",
                year: "numeric"
            }
        )
    );

    const trendValues = sortedDates.map(
        date => dateCounts[date]
    );

    reportTrendChart?.destroy();

    reportTrendChart = new Chart(trendCanvas, {

        type: "line",

        data: {
            labels: trendLabels,

            datasets: [{
                label: "Incidents",
                data: trendValues,

                borderColor: "#38bdf8",
                backgroundColor: "rgba(56, 189, 248, 0.12)",

                fill: true,
                tension: 0.35,

                pointRadius: 5,
                pointHoverRadius: 7
            }]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    labels: {
                        color: "#cbd5e1"
                    }
                }
            },

            scales: {
                x: {
                    ticks: {
                        color: "#94a3b8"
                    },

                    grid: {
                        color: "rgba(148, 163, 184, 0.08)"
                    }
                },

                y: {
                    beginAtZero: true,

                    ticks: {
                        color: "#94a3b8",
                        precision: 0
                    },

                    grid: {
                        color: "rgba(148, 163, 184, 0.08)"
                    }
                }
            }
        }
    });
}

let auditRecords = [];

function initializeAuditLogs() {

    document.getElementById("refreshAuditLogs")
        ?.addEventListener("click", loadAuditLogs);

    document.getElementById("auditSearch")
        ?.addEventListener("input", renderAuditLogs);

    document.getElementById("auditActivityType")
        ?.addEventListener("change", renderAuditLogs);

    document.getElementById("auditUserFilter")
        ?.addEventListener("input", renderAuditLogs);
}

async function loadAuditLogs() {

    const table = document.getElementById("auditLogsTable");
    const refreshButton = document.getElementById("refreshAuditLogs");

    if (!table) return;

    table.replaceChildren();

    const loadingRow = document.createElement("tr");
    const loadingCell = createCell("Loading audit records...");

    loadingCell.colSpan = 6;

    loadingRow.appendChild(loadingCell);
    table.appendChild(loadingRow);

    if (refreshButton) {
        refreshButton.disabled = true;
        refreshButton.textContent = "Loading...";
    }

    try {

        if (!incidentsData.length) {
            await loadIncidents();
        }

        const results = await Promise.allSettled(

            incidentsData.map(incident =>
                apiRequest(`/incidents/${incident.id}/investigation`)
            )

        );

        const records = [];

        results.forEach((result, index) => {

            if (result.status !== "fulfilled") {
                console.error(
                    "Unable to retrieve audit history:",
                    result.reason
                );
                return;
            }

            const investigation = result.value;
            const incident = investigation.incident || incidentsData[index];

            const incidentId = incident.id;

            (investigation.statusHistory || []).forEach(item => {

                records.push({

                    id: `STATUS-${item.historyId}`,
                    incidentId: incidentId,

                    type: "STATUS_CHANGE",

                    description:
                        `${item.previousStatus || "N/A"} → ` +
                        `${item.newStatus || "N/A"}` +
                        (item.action ? ` | ${item.action}` : ""),

                    username: item.changedBy,
                    timestamp: item.changedAt

                });

            });

            (investigation.investigationNotes || []).forEach(item => {

                records.push({

                    id: `NOTE-${item.noteId}`,
                    incidentId: incidentId,

                    type: "INVESTIGATION_NOTE",

                    description: item.note,

                    username: item.createdBy,
                    timestamp: item.createdAt

                });

            });

            (investigation.assignmentHistory || []).forEach(item => {

                records.push({

                    id: `ASSIGNMENT-${item.assignmentId}`,
                    incidentId: incidentId,

                    type: "ASSIGNMENT",

                    description:
                        `Assigned to ${item.assignedTo || "N/A"}` +
                        (item.assignmentNote
                            ? ` | ${item.assignmentNote}`
                            : ""),

                    username: item.assignedBy,
                    timestamp: item.assignedAt

                });

            });

        });


        auditRecords = records.sort((a, b) => {

            const dateA = new Date(a.timestamp).getTime() || 0;
            const dateB = new Date(b.timestamp).getTime() || 0;

            return dateB - dateA;

        });

        updateAuditMetrics();
        renderAuditLogs();

    } catch (error) {

        console.error("Audit log loading failed:", error);

        table.replaceChildren();

        const row = document.createElement("tr");
        const cell = createCell(
            `Unable to load audit records: ${error.message}`
        );

        cell.colSpan = 6;

        row.appendChild(cell);
        table.appendChild(row);

    } finally {

        if (refreshButton) {
            refreshButton.disabled = false;
            refreshButton.textContent = "Refresh Audit Logs";
        }

    }
}


function updateAuditMetrics() {

    const total = auditRecords.length;

    const statusChanges = auditRecords.filter(
        item => item.type === "STATUS_CHANGE"
    ).length;

    const notes = auditRecords.filter(
        item => item.type === "INVESTIGATION_NOTE"
    ).length;

    const assignments = auditRecords.filter(
        item => item.type === "ASSIGNMENT"
    ).length;

    setText("auditTotalActivities", total);
    setText("auditStatusChanges", statusChanges);
    setText("auditInvestigationNotes", notes);
    setText("auditAssignments", assignments);
}

function renderAuditLogs() {

    const table = document.getElementById("auditLogsTable");

    if (!table) return;

    table.replaceChildren();

    const search = (
        document.getElementById("auditSearch")?.value || ""
    ).trim().toLowerCase();

    const activityType =
        document.getElementById("auditActivityType")?.value || "ALL";

    const username = (
        document.getElementById("auditUserFilter")?.value || ""
    ).trim().toLowerCase();


    const filtered = auditRecords.filter(record => {

        const incidentId = formatIncidentId(record.incidentId);

        const matchesSearch = [

            record.id,
            incidentId,
            record.description,
            record.username

        ].some(value =>
            String(value ?? "").toLowerCase().includes(search)
        );

        const matchesType =
            activityType === "ALL" ||
            record.type === activityType;

        const matchesUsername =
            !username ||
            String(record.username ?? "")
                .toLowerCase()
                .includes(username);

        return matchesSearch && matchesType && matchesUsername;

    });


    setText("auditResultCount", `${filtered.length} records`);


    if (!filtered.length) {

        const row = document.createElement("tr");
        const cell = createCell("No matching audit records found.");

        cell.colSpan = 6;

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }


    filtered.forEach(record => {

        const row = document.createElement("tr");

        row.append(
            createCell(record.id),
            createCell(formatIncidentId(record.incidentId))
        );

        const typeCell = document.createElement("td");

        const typeBadge = createBadge(
            record.type.replace(/_/g, " "),
            "status"
        );

        typeCell.appendChild(typeBadge);

        row.appendChild(typeCell);

        row.append(
            createCell(record.description),
            createCell(record.username),
            createCell(formatDate(record.timestamp))
        );

        table.appendChild(row);

    });

}


let usersData = [];

function initializeUserManagement() {
    document.getElementById("createUserForm")
        ?.addEventListener("submit", createUser);

    document.getElementById("refreshUsersButton")
        ?.addEventListener("click", loadUsers);
}

async function loadUsers() {
    if (currentRole !== "SUPERVISOR") return;

    const table = document.getElementById("usersTableBody");
    const refreshButton = document.getElementById("refreshUsersButton");

    if (!table) return;

    table.replaceChildren();

    const loadingRow = document.createElement("tr");
    const loadingCell = createCell("Loading user accounts...");
    loadingCell.colSpan = 6;
    loadingRow.appendChild(loadingCell);
    table.appendChild(loadingRow);

    if (refreshButton) {
        refreshButton.disabled = true;
        refreshButton.textContent = "Loading...";
    }

    try {
        const users = await apiRequest("/users");

        usersData = Array.isArray(users) ? users : [];

        updateUserMetrics();
        renderUsersTable();

    } catch (error) {
        console.error("Unable to load users:", error);

        table.replaceChildren();

        const row = document.createElement("tr");
        const cell = createCell(
            `Unable to load users: ${error.message}`
        );

        cell.colSpan = 6;
        row.appendChild(cell);
        table.appendChild(row);

    } finally {
        if (refreshButton) {
            refreshButton.disabled = false;
            refreshButton.textContent = "Refresh Users";
        }
    }
}

function updateUserMetrics() {
    const total = usersData.length;

    const active = usersData.filter(
        user => user.enabled === true
    ).length;

    const disabled = usersData.filter(
        user => user.enabled === false
    ).length;

    const supervisors = usersData.filter(
        user => user.role === "SUPERVISOR"
    ).length;

    setText("userTotalCount", total);
    setText("userActiveCount", active);
    setText("userDisabledCount", disabled);
    setText("userSupervisorCount", supervisors);
}

function renderUsersTable() {
    const table = document.getElementById("usersTableBody");

    if (!table) return;

    table.replaceChildren();

    if (!usersData.length) {
        const row = document.createElement("tr");
        const cell = createCell("No registered users found.");

        cell.colSpan = 6;
        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    usersData.forEach(user => {
        const row = document.createElement("tr");

        row.append(
            createCell(user.id),
            createCell(user.username)
        );

        // Role selector
        const roleCell = document.createElement("td");
        const roleSelect = document.createElement("select");

        ["ANALYST", "SUPERVISOR"].forEach(role => {
            const option = document.createElement("option");

            option.value = role;
            option.textContent = role;
            option.selected = user.role === role;

            roleSelect.appendChild(option);
        });

        roleCell.appendChild(roleSelect);

        // Account status
        const statusCell = document.createElement("td");

        const statusBadge = createBadge(
            user.enabled ? "ACTIVE" : "DISABLED",
            "status"
        );

        statusCell.appendChild(statusBadge);

        // Created date
        const createdCell = createCell(
            formatDate(user.createdAt)
        );

        // Actions
        const actionCell = document.createElement("td");

        const updateRoleButton = document.createElement("button");
        updateRoleButton.type = "button";
        updateRoleButton.className = "view-incident-btn";
        updateRoleButton.textContent = "Update Role";

        updateRoleButton.addEventListener("click", async () => {
            await updateUserRole(user, roleSelect.value, updateRoleButton);
        });

        const statusButton = document.createElement("button");
        statusButton.type = "button";
        statusButton.className = "view-incident-btn";
        statusButton.textContent = user.enabled ? "Deactivate" : "Activate";
        statusButton.style.marginLeft = "8px";

        statusButton.addEventListener("click", async () => {
            await updateUserStatus(user, statusButton);
        });

        actionCell.append(updateRoleButton, statusButton);

        row.append(
            roleCell,
            statusCell,
            createdCell,
            actionCell
        );

        table.appendChild(row);
    });
}

async function createUser(event) {
    event.preventDefault();

    if (currentRole !== "SUPERVISOR") {
        alert("Only supervisors can create users.");
        return;
    }

    const usernameInput = document.getElementById("newUsername");
    const passwordInput = document.getElementById("newUserPassword");
    const roleInput = document.getElementById("newUserRole");
    const message = document.getElementById("createUserMessage");
    const button = document.getElementById("createUserButton");

    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    const role = roleInput.value;

    message.textContent = "";

    if (username.length < 3) {
        message.textContent = "Username must contain at least 3 characters.";
        return;
    }

    if (password.length < 12 || password.length > 72) {
        message.textContent = "Password must contain 12 to 72 characters.";
        return;
    }

    button.disabled = true;
    button.textContent = "Creating...";

    try {
        await apiRequest("/users", {
            method: "POST",
            body: JSON.stringify({
                username,
                password,
                role
            })
        });

        message.textContent = `User '${username}' created successfully.`;
        message.style.color = "#22c55e";

        document.getElementById("createUserForm").reset();

        await loadUsers();

    } catch (error) {
        message.textContent = error.message || "Unable to create user.";
        message.style.color = "#ef4444";

    } finally {
        button.disabled = false;
        button.textContent = "Create User";
    }
}

async function updateUserRole(user, newRole, button) {
    if (newRole === user.role) {
        alert("The user already has this role.");
        return;
    }

    if (!confirm(
        `Change ${user.username}'s role from ${user.role} to ${newRole}?`
    )) {
        return;
    }

    button.disabled = true;
    button.textContent = "Updating...";

    try {
        await apiRequest(`/users/${user.id}/role`, {
            method: "PATCH",
            body: JSON.stringify({
                role: newRole
            })
        });

        alert("User role updated successfully.");

        await loadUsers();

    } catch (error) {
        alert(error.message || "Unable to update user role.");

    } finally {
        button.disabled = false;
        button.textContent = "Update Role";
    }
}

async function updateUserStatus(user, button) {
    const newStatus = !user.enabled;

    const action = newStatus ? "activate" : "deactivate";

    if (!confirm(
        `Are you sure you want to ${action} ${user.username}'s account?`
    )) {
        return;
    }

    button.disabled = true;
    button.textContent = "Updating...";

    try {
        await apiRequest(`/users/${user.id}/status`, {
            method: "PATCH",
            body: JSON.stringify({
                enabled: newStatus
            })
        });

        alert(`User account ${action}d successfully.`);

        await loadUsers();

    } catch (error) {
        alert(error.message || "Unable to update account status.");

    } finally {
        button.disabled = false;
        button.textContent = user.enabled ? "Deactivate" : "Activate";
    }
}

function initializeNetworkMonitoring() {
    document.getElementById("refreshNetworkEvents")
        ?.addEventListener("click", loadNetworkEvents);
}


async function loadNetworkEvents() {
    const table = document.getElementById("networkEventsTable");
    const info = document.getElementById("networkEventInfo");
    const button = document.getElementById("refreshNetworkEvents");

    if (!table) return;

    table.replaceChildren();

    const loadingRow = document.createElement("tr");
    const loadingCell = createCell("Loading network telemetry...");
    loadingCell.colSpan = 10;
    loadingRow.appendChild(loadingCell);
    table.appendChild(loadingRow);

    if (button) {
        button.disabled = true;
        button.textContent = "Loading...";
    }

    try {
        const response = await apiRequest(
            "/splunk/network-events?limit=100"
        );

        let rawData = response;

        if (
            response &&
            !Array.isArray(response) &&
            typeof response.message === "string"
        ) {
            rawData = response.message;
        }

        let events = [];

        if (Array.isArray(rawData)) {
            events = rawData;
        } else if (typeof rawData === "string") {
            events = rawData
                .split(/\r?\n/)
                .filter(line => line.trim().length > 0)
                .map(line => JSON.parse(line));
        } else if (rawData && typeof rawData === "object") {
            events = [rawData];
        }

        const records = events
            .map(event => event.result || event)
            .filter(record => record.orig_h && record.resp_h);

        renderNetworkCharts(records);
        const sources = new Set(records.map(x => x.orig_h));
        const destinations = new Set(records.map(x => x.resp_h));
        const protocols = new Set(
            records.map(x => x.proto).filter(Boolean)
        );

        setText("networkConnections", records.length);
        setText("networkSources", sources.size);
        setText("networkDestinations", destinations.size);
        setText("networkProtocols", protocols.size);

        table.replaceChildren();

        if (!records.length) {
            const row = document.createElement("tr");
            const cell = createCell("No network events returned.");
            cell.colSpan = 10;
            row.appendChild(cell);
            table.appendChild(row);
        }

        records.forEach(record => {
            const row = document.createElement("tr");

            row.append(
                createCell(formatDate(record._time)),
                createCell(record.orig_h),
                createCell(record.orig_p),
                createCell(record.resp_h),
                createCell(record.resp_p),
                createCell(record.proto),
                createCell(record.service === "-" ? "N/A" : record.service),
                createCell(record.orig_bytes),
                createCell(record.resp_bytes),
                createCell(record.conn_state)
            );

            table.appendChild(row);
        });

        if (info) {
            info.textContent =
                `Successfully loaded ${records.length} network connections from Splunk.`;
        }

    } catch (error) {
        console.error("Network telemetry loading failed:", error);

        table.replaceChildren();

        const row = document.createElement("tr");
        const cell = createCell(
            `Unable to load network telemetry: ${error.message}`
        );

        cell.colSpan = 10;
        row.appendChild(cell);
        table.appendChild(row);

        if (info) {
            info.textContent = "Network telemetry retrieval failed.";
        }

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Refresh Network Events";
        }
    }
}


function renderNetworkCharts(records) {
    if (typeof Chart === "undefined") return;

    const protocolCanvas =
        document.getElementById("networkProtocolChart");

    const destinationCanvas =
        document.getElementById("networkDestinationChart");

    const trafficCanvas =
        document.getElementById("networkTrafficChart");

    const textColor = "#cbd5e1";
    const gridColor = "rgba(148,163,184,0.10)";

    const protocolCounts = {};

    records.forEach(record => {
        const protocol = record.proto || "Unknown";
        protocolCounts[protocol] =
            (protocolCounts[protocol] || 0) + 1;
    });

    const destinationStats = {};

    records.forEach(record => {
        const destination = record.resp_h;

        if (!destination) return;

        if (!destinationStats[destination]) {
            destinationStats[destination] = {
                connections: 0,
                bytesSent: 0,
                bytesReceived: 0
            };
        }

        const stats = destinationStats[destination];

        stats.connections++;

        const sent = Number(record.orig_bytes);
        const received = Number(record.resp_bytes);

        stats.bytesSent += Number.isFinite(sent) ? sent : 0;
        stats.bytesReceived += Number.isFinite(received) ? received : 0;
    });

    const topDestinations = Object.entries(destinationStats)
        .sort((a, b) =>
            b[1].connections - a[1].connections
        )
        .slice(0, 8);

    const topTraffic = Object.entries(destinationStats)
        .sort((a, b) =>
            (b[1].bytesSent + b[1].bytesReceived) -
            (a[1].bytesSent + a[1].bytesReceived)
        )
        .slice(0, 8);

    // Destroy old charts before refreshing.
    networkProtocolChart?.destroy();
    networkDestinationChart?.destroy();
    networkTrafficChart?.destroy();

    networkProtocolChart = null;
    networkDestinationChart = null;
    networkTrafficChart = null;

    if (protocolCanvas) {
        networkProtocolChart = new Chart(protocolCanvas, {
            type: "doughnut",
            data: {
                labels: Object.keys(protocolCounts),
                datasets: [{
                    data: Object.values(protocolCounts),
                    backgroundColor: [
                        "#38bdf8",
                        "#22c55e",
                        "#f59e0b",
                        "#a78bfa",
                        "#ef4444"
                    ],
                    borderColor: "#0c1b2b",
                    borderWidth: 3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: textColor,
                            padding: 16
                        }
                    }
                }
            }
        });
    }

    if (destinationCanvas) {
        networkDestinationChart = new Chart(destinationCanvas, {
            type: "bar",
            data: {
                labels: topDestinations.map(item => item[0]),
                datasets: [{
                    label: "Connections",
                    data: topDestinations.map(
                        item => item[1].connections
                    ),
                    backgroundColor: "#38bdf8",
                    borderRadius: 5
                }]
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: textColor }
                    }
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: {
                            color: textColor,
                            precision: 0
                        },
                        grid: { color: gridColor }
                    },
                    y: {
                        ticks: { color: textColor },
                        grid: { color: gridColor }
                    }
                }
            }
        });
    }

    if (trafficCanvas) {
        networkTrafficChart = new Chart(trafficCanvas, {
            type: "bar",
            data: {
                labels: topTraffic.map(item => item[0]),
                datasets: [
                    {
                        label: "Bytes Sent",
                        data: topTraffic.map(
                            item => item[1].bytesSent
                        ),
                        backgroundColor: "#38bdf8",
                        borderRadius: 4
                    },
                    {
                        label: "Bytes Received",
                        data: topTraffic.map(
                            item => item[1].bytesReceived
                        ),
                        backgroundColor: "#22c55e",
                        borderRadius: 4
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { color: textColor }
                    },
                    tooltip: {
                        callbacks: {
                            label: context =>
                                `${context.dataset.label}: ${
                                    Number(context.raw).toLocaleString("en-IN")
                                } bytes`
                        }
                    }
                },
                scales: {
                    x: {
                        ticks: { color: textColor },
                        grid: { color: gridColor }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: {
                            color: textColor,
                            callback: value =>
                                Number(value).toLocaleString("en-IN")
                        },
                        grid: { color: gridColor }
                    }
                }
            }
        });
    }
}
