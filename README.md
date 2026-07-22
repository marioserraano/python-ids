# 🛡️ Python Lightweight IDS (Intrusion Detection System)

> A performance-oriented, modular intrusion detection system featuring stateful packet analysis, structured logging, and asynchronous alerting.

This project implements a lightweight network IDS using Python and Scapy. It is designed following Object-Oriented Programming (OOP) principles and Separation of Concerns (SoC), decoupling packet ingestion, the detection engine, and the output/logging pipeline.

## ✨ Key Features

*   **Stateful Analysis (Rate-Limiting):** Detects network scans (e.g., SYN Floods) by maintaining temporal state and packet counts per source IP in memory to minimize false positives.
*   **Deep Packet Inspection (DPI):** Analyzes the *Raw* layer (payload) to detect application-level attack signatures (e.g., plain-text SQL Injections).
*   **Structured Logging for SIEMs:** Generates logs in **JSONL (JSON Lines)** format with O(1) append-only file operations, optimized for ingestion by platforms like Splunk or ElasticSearch.
*   **Asynchronous Alerting (Non-blocking I/O):** Securely integrates with Webhooks (Discord/Slack) using background `threading` to prevent HTTP POST latency from blocking the main packet capture loop.

## 🏗️ Architecture & Data Flow

The system follows a modular pipeline architecture:

1.  **`PacketSniffer` (Ingestion Layer):** Efficiently listens to network traffic without storing packets in memory (`store=False`), immediately delegating analysis to the engine.
2.  **`DetectionEngine` (Business Logic Layer):** Evaluates metadata (IP/TCP layers) and payloads against time-based thresholds and known signatures.
3.  **`AlertLogger` (Output Layer):** Receives confirmed threat events and processes them concurrently: writing to local disk (JSONL) and triggering remote alerts (Webhook via background thread).

## 🚀 Installation and Usage

### Prerequisites
*   Python 3.8+
*   Administrator / Root privileges (required for raw socket network capture).
*   `Npcap` library installed (Windows users only).

### Environment Setup

1. Clone the repository:
   git clone [https://github.com/YOUR_USERNAME/python-ids.git](https://github.com/YOUR_USERNAME/python-ids.git)
   cd python-ids

2. Create and activate a virtual environment:
python -m venv venv
> On Windows: venv\Scripts\activate

> On Linux/Mac: source venv/bin/activate

3. Install dependencies:
pip install -r requirements.txt

4. Securely configure environment variables:
* Create a `.env` file in the project root (you can copy `.env.example` if available).
* Add your webhook URL:
DISCORD_WEBHOOK_URL="[https://discord.com/api/webhooks/](https://discord.com/api/webhooks/)..."

### Execution

Run the main script with elevated privileges:
python src/main.py

## 🔒 Security Considerations

* **Secret Management:** Webhooks and tokens are loaded dynamically via `python-dotenv`. The `.env` file is strictly excluded from version control via `.gitignore`.
* **Data Privacy:** Log files (`*.log`) that may contain real local/public IP addresses or sensitive payloads are excluded from the repository to prevent data leaks.

## 🗺️ Roadmap & Future Work

*   [ ] **Offline PCAP Analysis:** Add support for ingesting `.pcap` files (using Scapy's `offline` parameter) to allow SOC analysts to perform forensic analysis on pre-recorded network traffic without running the sniffer live.
*   [ ] **Command-Line Interface (CLI):** Implement Python's native `argparse` to allow users to dynamically pass configuration arguments (e.g., `--interface`, `--log-file`, `--pcap`) directly from the terminal.
*   [ ] **Dynamic Rule Configuration:** Decouple the hardcoded threat signatures (like SQLi payloads or SYN thresholds) into an external `rules.json` file. This will allow updating Threat Intelligence rules without modifying the core Python engine.