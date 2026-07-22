import json
import threading
import time
import os
import requests

class AlertLogger:
    def __init__(self, filepath="alerts.log", webhook_url=None):
        """
        Initializes the alert logger.
        :param filepath: Path to the log file where alerts will be saved in JSONL format
        :param webhook_url: Optional Discord/Stack webhook URL for sending alerts.
        """
        self.filepath = filepath
        self.webhook_url = webhook_url  # URL del webhook de Discord, si se desea usar.

        webhook_status = "Enabled" if self.webhook_url else "Disabled"
        print(f"[*] Logger initialized. Writing to: {self.filepath}. Webhook URL: {webhook_status}")

    def log_alert(self, alert_type, src_ip, dst_port, details=""):
        """
        Saves an alert to the log file in JSONL format and sends it to the webhook if configured.
        :param alert_type: Type of the alert (e.g., "SYN Scan", "SQL Injection").
        :param src_ip: Source IP address of the alert.
        :param dst_port: Destination port of the alert.
        :param details: Additional details about the alert.
        """
        alert_data = {
            "timestamp": time.time(),
            "alert_type": alert_type,
            "src_ip": src_ip,
            "dst_port": dst_port,
            "details": details
        }
        
        alert_json = json.dumps(alert_data)
        with open(self.filepath, "a") as f:
            json_line = alert_json + "\n"
            f.write(json_line)
            
        self.send_webhook(alert_data)

    def send_webhook(self, alert_data):
        if not self.webhook_url:
            return

        # We send the webhook in a separate thread to avoid blocking the main packet capture loop.
        webhook_thread = threading.Thread(target=self._send_webhook_request, args=(alert_data,))
        webhook_thread.start()

    def _send_webhook_request(self, alert_data):
        """
        Private function that runs in the background.
        This is where the blocking network code lives.
        """
        discord_payload = {
            "content": f"🚨 **IDS ALERT** 🚨\n**Type:** {alert_data['alert_type']}\n**Source:** {alert_data['src_ip']}"
        }
        
        try:
            response = requests.post(self.webhook_url, json=discord_payload, timeout=2)
            if response.status_code != 204:
                print(f"[!] Error sending webhook: {response.status_code}")
        except Exception as e:
            print(f"[!] Network exception sending webhook: {e}")