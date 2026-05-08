# WinTrust Auditor

WinTrust Auditor is a local web application built with Python and JavaScript that automates the extraction and monitoring of security configurations in Windows environments. It is designed to assist in technical security audits by collecting system data without requiring third-party agents.

## Overview

The tool executes PowerShell commands through a Python backend to gather the current state of critical OS security features. The results are stored locally in a SQLite database to maintain a historical record of the system's compliance over time, and are displayed via a REST API on a local HTML/JS frontend.

## Key Features

* **Security Configuration Audit:** Verifies the operational status of the Windows Firewall profiles, Windows Defender Real-Time Protection, and Remote Desktop Protocol (RDP / Port 3389).
* **Network Port Monitoring:** Extracts all actively listening TCP ports. It automatically categorizes them into two groups:
  * **Internal Ports:** Bound to `127.0.0.1` or `::1` (safe local services).
  * **Exposed Ports:** Bound to `0.0.0.0` or external IPs (potential attack surface).
* **Data Integrity:** Generates a SHA-256 hash for every scan based on the collected parameters, timestamp, and hostname. This provides a mechanism to verify that the historical data has not been manually altered in the database.
* **Local Historical Storage:** Automatically provisions a SQLite database (`audit_history.db`) to log all scan results for timeline analysis.

## System Requirements

* Windows Operating System (requires native PowerShell access).
* Python 3.8 or higher.

## Installation and Execution

1. **Install required Python packages:**
   The backend relies on the FastAPI framework and the Uvicorn ASGI server.
   
   Run this command in your terminal:
   `pip install fastapi uvicorn`

2. **Start the Backend API:**
   Navigate to the directory containing `main.py` and start the server.
   
   Run this command in your terminal:
   `uvicorn main:app --reload`
   
   *The API will be available at http://127.0.0.1:8000.*

3. **Access the Interface:**
   Open the `index.html` file in any modern web browser. 

## Project Structure

* `main.py`: The FastAPI backend. Contains the SQLite database initialization, the subprocess logic to execute PowerShell commands, and the API endpoints.
* `index.html`: The frontend dashboard. Uses vanilla JavaScript to interact with the backend and render the data dynamically.
* `audit_history.db`: A SQLite database file (created automatically on the first run) that stores the scan history.