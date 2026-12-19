
from flask import Flask, render_template, request, jsonify
from collections import Counter
from pathlib import Path
import re

app = Flask(__name__)

# Maximum upload size: 10 MB
MAX_FILE_SIZE = 10 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE

ALLOWED_EXTENSIONS = {".txt", ".log", ".csv"}

# Patterns for basic log analysis
FAILED_PATTERN = re.compile(
    r"failed login|login failed|authentication failure|"
    r"invalid password|invalid user|unauthorized",
    re.IGNORECASE
)

SUCCESS_PATTERN = re.compile(
    r"login successful|successful login|"
    r"accepted password|authentication success",
    re.IGNORECASE
)

ERROR_PATTERN = re.compile(
    r"\bERROR\b|\bCRITICAL\b|\bFATAL\b",
    re.IGNORECASE
)

# Basic IPv4 address pattern
IP_PATTERN = re.compile(
    r"(?<![\d.])"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![\d.])"
)


def valid_ip(ip):
    """Check whether an address is a valid IPv4 address."""
    parts = ip.split(".")

    return (
        len(parts) == 4
        and all(
            part.isdigit() and 0 <= int(part) <= 255
            for part in parts
        )
    )


def analyze_logs(content):
    """Analyze uploaded text logs using basic detection rules."""

    lines = content.splitlines()

    failed_logins = 0
    successful_logins = 0
    errors = 0

    failed_ips = Counter()
    suspicious_lines = []

    for line_number, line in enumerate(lines, start=1):

        failed = bool(FAILED_PATTERN.search(line))
        success = bool(SUCCESS_PATTERN.search(line))
        error = bool(ERROR_PATTERN.search(line))

        # Detect failed login attempts
        if failed:
            failed_logins += 1

            # Find valid IPv4 addresses in the failed-login line
            ips = {
                ip for ip in IP_PATTERN.findall(line)
                if valid_ip(ip)
            }

            for ip in ips:
                failed_ips[ip] += 1

            suspicious_lines.append({
                "line": line_number,
                "event": "Failed Login",
                "details": line[:300]
            })

        # Detect successful logins
        if success:
            successful_logins += 1

        # Detect system errors
        if error:
            errors += 1

            if not failed:
                suspicious_lines.append({
                    "line": line_number,
                    "event": "System Error",
                    "details": line[:300]
                })

    # Find IP addresses with at least five failed-login events
    repeated_failures = [
        {
            "ip": ip,
            "attempts": attempts
        }
        for ip, attempts in failed_ips.most_common()
        if attempts >= 5
    ]

    # Prepare the top eight IP addresses for the frontend chart
    top_failed_ips = [
        {
            "ip": ip,
            "attempts": attempts
        }
        for ip, attempts in failed_ips.most_common(8)
    ]

    # Calculate a simple, rule-based security risk score
    risk_score = 0

    # Failed login attempts: maximum 40 points
    risk_score += min(failed_logins * 2, 40)

    # Unique IP addresses associated with failed logins: maximum 20
    risk_score += min(len(failed_ips) * 5, 20)

    # System errors: maximum 20 points
    risk_score += min(errors * 2, 20)

    # Additional points if any IP has at least ten failed attempts
    if any(attempts >= 10 for attempts in failed_ips.values()):
        risk_score += 20

    # Keep the score between 0 and 100
    risk_score = min(risk_score, 100)

    # Assign a threat level
    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "total_lines": len(lines),
        "failed_logins": failed_logins,
        "successful_logins": successful_logins,
        "errors": errors,

        "unique_failed_login_ips": len(failed_ips),
        "repeated_failures": repeated_failures,
        "top_failed_ips": top_failed_ips,

        "risk_score": risk_score,
        "risk_level": risk_level,

        "suspicious_events": suspicious_lines[:100],
        "events_truncated": len(suspicious_lines) > 100
    }


@app.route("/")
def home():
    """Display the CyberShield homepage."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """Receive and analyze an uploaded log file."""

    if "logFile" not in request.files:
        return jsonify({
            "error": "Please upload a log file."
        }), 400

    file = request.files["logFile"]

    if not file.filename:
        return jsonify({
            "error": "No file selected."
        }), 400

    # Check the file extension
    extension = Path(file.filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        return jsonify({
            "error": "Only TXT, LOG, and CSV files are supported."
        }), 400

    # Read at most 10 MB plus one byte to detect oversized files
    raw_content = file.stream.read(MAX_FILE_SIZE + 1)

    if len(raw_content) > MAX_FILE_SIZE:
        return jsonify({
            "error": "The file exceeds the 10 MB limit."
        }), 413

    if not raw_content:
        return jsonify({
            "error": "The uploaded file is empty."
        }), 400

    # Decode the uploaded file
    try:
        content = raw_content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return jsonify({
            "error": "Please upload a UTF-8 encoded text log."
        }), 400

    # Analyze the log contents
    results = analyze_logs(content)

    # Include the uploaded filename in the response
    results["filename"] = Path(file.filename).name

    return jsonify(results)


@app.errorhandler(413)
def file_too_large(error):
    """Handle uploads exceeding the configured size limit."""
    return jsonify({
        "error": "The file exceeds the 10 MB limit."
    }), 413


if __name__ == "__main__":
    app.run(debug=True)