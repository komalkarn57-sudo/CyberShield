// ===== MOBILE NAVIGATION =====

const menuButton = document.getElementById("menuButton");
const navLinks = document.getElementById("navLinks");

if (menuButton && navLinks) {
    menuButton.addEventListener("click", () => {
        navLinks.classList.toggle("show");

        const icon = menuButton.querySelector("i");

        if (icon) {
            icon.classList.toggle("fa-bars");
            icon.classList.toggle("fa-xmark");
        }
    });

    document.querySelectorAll(".nav-links a").forEach(link => {
        link.addEventListener("click", () => {
            navLinks.classList.remove("show");

            const icon = menuButton.querySelector("i");

            if (icon) {
                icon.classList.add("fa-bars");
                icon.classList.remove("fa-xmark");
            }
        });
    });
}


// ===== FILE UPLOAD ELEMENTS =====

const fileInput = document.getElementById("logFile");
const dropZone = document.getElementById("dropZone");
const fileTitle = document.getElementById("fileTitle");
const fileDescription = document.getElementById("fileDescription");
const selectedFile = document.getElementById("selectedFile");
const fileName = document.getElementById("fileName");

const uploadForm = document.getElementById("uploadForm");
const analyzeButton = document.getElementById("analyzeButton");

const maxFileSize = 10 * 1024 * 1024;
const allowedExtensions = [".txt", ".log", ".csv"];


// ===== FILE VALIDATION =====

function validateFile(file) {
    if (!file) {
        return "Please select a file.";
    }

    const dotIndex = file.name.lastIndexOf(".");

    const extension = dotIndex >= 0
        ? file.name.slice(dotIndex).toLowerCase()
        : "";

    if (!allowedExtensions.includes(extension)) {
        return "Please choose a TXT, LOG, or CSV file.";
    }

    if (file.size > maxFileSize) {
        return "File size must not exceed 10 MB.";
    }

    if (file.size === 0) {
        return "The selected file is empty.";
    }

    return null;
}


// ===== DISPLAY SELECTED FILE =====

function displayFile(file) {
    const error = validateFile(file);

    if (error) {
        fileInput.value = "";

        if (selectedFile) {
            selectedFile.classList.remove("visible");
        }

        if (fileTitle) {
            fileTitle.textContent = "Drop your log file here";
        }

        if (fileDescription) {
            fileDescription.textContent = "or click to browse files";
        }

        alert(error);
        return false;
    }

    if (fileTitle) {
        fileTitle.textContent = "Your file is ready!";
    }

    if (fileDescription) {
        fileDescription.textContent = "Ready for analysis";
    }

    if (fileName) {
        fileName.textContent =
            `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    }

    if (selectedFile) {
        selectedFile.classList.add("visible");
    }

    return true;
}


// ===== FILE INPUT CHANGE =====

if (fileInput) {
    fileInput.addEventListener("change", () => {
        if (fileInput.files.length > 0) {
            displayFile(fileInput.files[0]);
        }
    });
}


// ===== DRAG AND DROP =====

if (dropZone && fileInput) {

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.add("dragover");
        });
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.remove("dragover");
        });
    });

    dropZone.addEventListener("drop", event => {
        const files = event.dataTransfer.files;

        if (!files.length) {
            return;
        }

        try {
            const transfer = new DataTransfer();

            transfer.items.add(files[0]);
            fileInput.files = transfer.files;

            displayFile(files[0]);

        } catch (error) {
            alert(
                "Please select the file using the Choose File area."
            );
        }
    });
}


// ===== CHART INSTANCES =====

let eventChart = null;
let ipChart = null;


// ===== CONNECT TO FLASK BACKEND =====

if (uploadForm) {

    uploadForm.addEventListener("submit", async event => {

        event.preventDefault();

        if (!fileInput || !fileInput.files.length) {
            alert("Please select a log file first.");
            return;
        }

        const file = fileInput.files[0];
        const error = validateFile(file);

        if (error) {
            alert(error);
            return;
        }

        const originalButtonHTML = analyzeButton
            ? analyzeButton.innerHTML
            : "Analyze Security Logs";

        if (analyzeButton) {
            analyzeButton.disabled = true;

            analyzeButton.innerHTML = `
                <i class="fa-solid fa-spinner fa-spin"></i>
                Analyzing Logs...
            `;
        }

        try {

            const formData = new FormData();

            // Must match request.files["logFile"] in app.py.
            formData.append("logFile", file);

            const response = await fetch("/analyze", {
                method: "POST",
                body: formData
            });

            const results = await response.json();

            if (!response.ok) {
                throw new Error(
                    results.error || "Unable to analyze the log file."
                );
            }

            displayResults(results);

        } catch (error) {

            console.error("Analysis error:", error);

            alert(
                "Analysis failed: " + error.message +
                "\n\nMake sure your Flask backend is running."
            );

        } finally {

            if (analyzeButton) {
                analyzeButton.disabled = false;
                analyzeButton.innerHTML = originalButtonHTML;
            }
        }
    });
}


// ===== SAFE HTML OUTPUT =====

function escapeHTML(value) {

    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}
// ===== DISPLAY ANALYSIS RESULTS =====

function displayResults(results) {

    let resultBox = document.getElementById("analysisResults");

    if (!resultBox) {
        resultBox = document.createElement("section");
        resultBox.id = "analysisResults";
        resultBox.className = "analysis-results";

        const analyzer = document.getElementById("analyzer");

        if (analyzer) {
            analyzer.appendChild(resultBox);
        } else {
            document.body.appendChild(resultBox);
        }
    }

    const repeatedIPs = results.repeated_failures || [];
    const topIPs = results.top_failed_ips || [];
    const events = results.suspicious_events || [];

    const riskScore = Math.max(
        0,
        Math.min(100, Number(results.risk_score) || 0)
    );

    const riskLevel = ["Low", "Medium", "High"].includes(results.risk_level)
        ? results.risk_level
        : "Low";


    // ===== REPEATED FAILED-LOGIN TABLE =====

    const ipRows = repeatedIPs.length
        ? repeatedIPs.map(item => `
            <tr>
                <td>${escapeHTML(item.ip)}</td>
                <td>${Number(item.attempts) || 0}</td>
                <td>
                    <span class="result-warning">Review</span>
                </td>
            </tr>
        `).join("")
        : `
            <tr>
                <td colspan="3">
                    No IPs met the repeated-failure threshold.
                </td>
            </tr>
        `;


    // ===== SECURITY EVENT TABLE =====

    const eventRows = events.length
        ? events.slice(0, 10).map(item => `
            <tr>
                <td>${Number(item.line) || ""}</td>
                <td>${escapeHTML(item.event)}</td>
                <td class="event-details">
                    ${escapeHTML(item.details)}
                </td>
            </tr>
        `).join("")
        : `
            <tr>
                <td colspan="3">
                    No matching events found.
                </td>
            </tr>
        `;


    // ===== BUILD SECURITY REPORT =====

    resultBox.innerHTML = `

        <div class="results-heading">

            <span class="section-label">
                ANALYSIS COMPLETE
            </span>

            <h2>Your Security Report</h2>

            <p>
                File: ${escapeHTML(results.filename || "Uploaded log")}
            </p>

            <p class="report-note">
                Results are based on basic text-matching rules.
                They are indicators for investigation, not proof
                of a security attack.
            </p>

            <div class="report-actions">
                <button
                    type="button"
                    class="report-download"
                    id="downloadReportButton"
                >
                    <i class="fa-solid fa-file-arrow-down"></i>
                    Download Security Report
                </button>
            </div>

        </div>


        <!-- SECURITY RISK ASSESSMENT -->

        <div class="risk-panel">

            <div class="risk-info">

                <span class="section-label">
                    SECURITY ASSESSMENT
                </span>

                <h3>Threat Level</h3>

                <p>
                    Risk assessment based on the uploaded log file.
                </p>

            </div>

            <div class="risk-score risk-${riskLevel.toLowerCase()}">

                <strong>${riskScore}</strong>

                <span>/ 100</span>

                <div class="risk-level">
                    ${riskLevel} Risk
                </div>

            </div>

        </div>


        <!-- STATISTICS -->

        <div class="results-grid">

            <div class="result-card">
                <span>Total Log Lines</span>
                <strong>${Number(results.total_lines) || 0}</strong>
            </div>

            <div class="result-card">
                <span>Failed Logins</span>
                <strong>${Number(results.failed_logins) || 0}</strong>
            </div>

            <div class="result-card">
                <span>Successful Logins</span>
                <strong>${Number(results.successful_logins) || 0}</strong>
            </div>

            <div class="result-card">
                <span>System Errors</span>
                <strong>${Number(results.errors) || 0}</strong>
            </div>

        </div>


        <!-- CHART SECTION -->

        <div class="charts-heading">

            <span class="section-label">
                VISUAL ANALYTICS
            </span>

            <h3>Security at a glance</h3>

            <p>
                Explore the activity detected in your uploaded log.
            </p>

        </div>

        <div class="charts-grid">

            <!-- DOUGHNUT CHART -->

            <article class="chart-card">

                <div class="chart-card-heading">

                    <div>
                        <h4>Event Overview</h4>
                        <p>Distribution of detected event types</p>
                    </div>

                    <span class="chart-icon green">
                        <i class="fa-solid fa-chart-pie"></i>
                    </span>

                </div>

                <div class="chart-container">

                    <canvas
                        id="eventChart"
                        role="img"
                        aria-label="Event overview doughnut chart">
                    </canvas>

                </div>

                <p class="chart-footnote">
                    Categories may overlap when one log line
                    matches multiple detection rules.
                </p>

            </article>


            <!-- BAR CHART -->

            <article class="chart-card">

                <div class="chart-card-heading">

                    <div>
                        <h4>Failed Login Activity</h4>
                        <p>Failed attempts grouped by IP address</p>
                    </div>

                    <span class="chart-icon purple">
                        <i class="fa-solid fa-chart-column"></i>
                    </span>

                </div>

                <div class="chart-container">

                    <canvas
                        id="ipChart"
                        role="img"
                        aria-label="Failed login attempts by IP address">
                    </canvas>

                </div>

                <p class="chart-footnote">
                    Showing up to 8 IP addresses with the most
                    failed-login events.
                </p>

            </article>

        </div>


        <!-- REPEATED FAILED LOGINS -->

        <h3 class="results-subtitle">
            <i class="fa-solid fa-triangle-exclamation"></i>
            Repeated Failed-Login Activity
        </h3>

        <div class="results-table-wrapper">

            <table class="results-table">

                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Failed Attempts</th>
                        <th>Status</th>
                    </tr>
                </thead>

                <tbody>
                    ${ipRows}
                </tbody>

            </table>

        </div>


        <!-- SECURITY EVENTS -->

        <h3 class="results-subtitle">
            <i class="fa-solid fa-list-check"></i>
            Matching Security Events
        </h3>

        <div class="results-table-wrapper">

            <table class="results-table">

                <thead>
                    <tr>
                        <th>Line</th>
                        <th>Event</th>
                        <th>Log Details</th>
                    </tr>
                </thead>

                <tbody>
                    ${eventRows}
                </tbody>

            </table>

        </div>

        ${
            results.events_truncated
                ? `
                    <p class="chart-footnote">
                        Only the first 100 matching events are displayed.
                    </p>
                `
                : ""
        }


        <div class="report-footer">

            <i class="fa-solid fa-leaf"></i>

            Stay aware. Investigate suspicious activity.

        </div>

    `;


    // ===== DOWNLOAD REPORT =====
    // Opens the browser print dialog, where the user can save as PDF.

    const downloadButton =
        document.getElementById("downloadReportButton");

    if (downloadButton) {

        downloadButton.addEventListener("click", function () {

            document.body.classList.add("printing-security-report");

            window.print();

            setTimeout(function () {
                document.body.classList.remove(
                    "printing-security-report"
                );
            }, 1000);

        });
    }


    // ===== DRAW CHARTS =====

    renderEventChart(results);
    renderIPChart(topIPs);


    // ===== SCROLL TO REPORT =====

    resultBox.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}
// ===== DOUGHNUT CHART =====

function renderEventChart(results) {

    const canvas = document.getElementById("eventChart");

    if (!canvas) {
        return;
    }

    if (typeof Chart === "undefined") {
        console.error("Chart.js has not loaded.");
        return;
    }

    if (eventChart) {
        eventChart.destroy();
    }

    eventChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: [
                "Failed Logins",
                "Successful Logins",
                "System Errors"
            ],

            datasets: [{

                data: [
                    results.failed_logins || 0,
                    results.successful_logins || 0,
                    results.errors || 0
                ],

                backgroundColor: [
                    "#F2A65A",
                    "#32C98B",
                    "#A58BEE"
                ],

                borderColor: "#FFFFFF",
                borderWidth: 4,
                hoverOffset: 8

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,
            cutout: "68%",

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {

                        usePointStyle: true,
                        pointStyle: "circle",
                        padding: 18,
                        color: "#657468",

                        font: {
                            family: "Inter",
                            size: 11
                        }

                    }

                },

                tooltip: {

                    backgroundColor: "#26332D",
                    padding: 12,
                    cornerRadius: 10

                }

            }

        }

    });
}


// ===== FAILED LOGIN BAR CHART =====

function renderIPChart(topIPs) {

    const canvas = document.getElementById("ipChart");

    if (!canvas) {
        return;
    }

    if (typeof Chart === "undefined") {
        console.error("Chart.js has not loaded.");
        return;
    }

    if (ipChart) {
        ipChart.destroy();
    }

    const labels = topIPs.map(item => item.ip);
    const values = topIPs.map(item => item.attempts);


    ipChart = new Chart(canvas, {

        type: "bar",

        data: {

            labels: labels,

            datasets: [{

                label: "Failed Login Attempts",

                data: values,

                backgroundColor: labels.map((_, index) =>
                    index === 0 ? "#ECA66A" : "#85D9AE"
                ),

                borderRadius: 8,
                borderSkipped: false,
                maxBarThickness: 38

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,
            indexAxis: "y",

            plugins: {

                legend: {
                    display: false
                },

                tooltip: {

                    backgroundColor: "#26332D",
                    padding: 12,
                    cornerRadius: 10,

                    callbacks: {

                        label: context =>
                            ` ${context.parsed.x} failed attempts`

                    }

                }

            },

            scales: {

                x: {

                    beginAtZero: true,

                    ticks: {
                        precision: 0,
                        color: "#7E8A80"
                    },

                    grid: {
                        color: "#EDF2E9"
                    },

                    title: {

                        display: true,
                        text: "Failed attempts",
                        color: "#7E8A80"

                    }

                },

                y: {

                    ticks: {

                        color: "#657468",

                        font: {
                            family: "Inter",
                            size: 10
                        }

                    },

                    grid: {
                        display: false
                    }

                }

            }

        }

    });
}