import json
import threading
import time
import os
import requests

class AlertLogger:
    def __init__(self, filepath="alerts.log", webhook_url=None):
        """
        Inicializa el sistema de logging.
        """
        self.filepath = filepath
        self.webhook_url = webhook_url  # URL del webhook de Discord, si se desea usar.

        webhook_status = "Habilitado" if self.webhook_url else "Deshabilitado"
        print(f"[*] Logger inicializado. Escribiendo en: {self.filepath}. Webhook URL: {webhook_status}")

    def log_alert(self, alert_type, src_ip, dst_port, details=""):
        """
        Guarda una alerta en formato JSONL y lanza el webhook.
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
            
        # ¡Importante! No olvides llamar a la función del webhook aquí
        self.send_webhook(alert_data)

    def send_webhook(self, alert_data):
        if not self.webhook_url:
            return
            
        # Instanciamos y arrancamos el hilo. El hilo principal termina esta función
        # inmediatamente y vuelve a capturar paquetes.
        webhook_thread = threading.Thread(target=self._send_webhook_request, args=(alert_data,))
        webhook_thread.start()

    def _send_webhook_request(self, alert_data):
        """
        Función privada que se ejecuta en BACKGROUND.
        Aquí es donde vive el código bloqueante de red.
        """
        discord_payload = {
            "content": f"🚨 **ALERTA IDS** 🚨\n**Tipo:** {alert_data['alert_type']}\n**Origen:** {alert_data['src_ip']}"
        }
        
        try:
            response = requests.post(self.webhook_url, json=discord_payload, timeout=2)
            if response.status_code != 204:
                print(f"[!] Error enviando webhook: {response.status_code}")
        except Exception as e:
            print(f"[!] Excepción de red enviando webhook: {e}")