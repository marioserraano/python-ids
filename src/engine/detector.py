import time

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

class DetectionEngine:
    def __init__(self, logger=None):
        """
        Inicializa el motor de detección.
        """
        print("[*] Motor de detección inicializado.")

        # Diccionario para rastrear cuántos SYNs envía cada IP
        self.syn_track = {}  
        self.SYN_THRESHOLD = 15 # Si manda más de 15 SYNs rápidos, es un escaneo
        self.logger = logger

    def evaluate(self, packet):
        """
        Evalúa un paquete contra las firmas de seguridad.
        """
        # Verificamos que tenga capa IP y TCP para nuestras reglas actuales
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return

        src_ip = packet[IP].src
        dst_port = packet[TCP].dport

        # Detección de SYN Scan
        flags = packet[TCP].flags
        if flags == "S":
            current_time = time.time()
            
            # Inicializar la IP en el diccionario si no existe
            if src_ip not in self.syn_track:
                self.syn_track[src_ip] = {'count': 1, 'first_seen': current_time}
            else:
                self.syn_track[src_ip]['count'] += 1
                
            # Si supera el umbral en menos de 2 segundos, alertamos
            time_diff = current_time - self.syn_track[src_ip]['first_seen']
            if self.syn_track[src_ip]['count'] > self.SYN_THRESHOLD and time_diff < 2.0:
                # Comprobamos que el logger existe antes de usarlo
                if self.logger:
                    self.logger.log_alert("SYN Scan", src_ip, dst_port, f"Detectado SYN Scan masivo desde {src_ip}")
                else:
                    print(f"[!] Alerta: SYN Scan masivo detectado desde {src_ip}") # Fallback a consola
                
                # Reseteamos el contador para no spamear
                self.syn_track[src_ip] = {'count': 1, 'first_seen': current_time}

        # Detección de Inyección SQL
        if packet.haslayer(Raw):
            payload_lower = packet[Raw].load.lower()
            if b"or 1=1" in payload_lower:
                if self.logger:
                    self.logger.log_alert("SQL Injection", src_ip, dst_port, f"Detectada inyección SQL desde {src_ip}")
                else:
                    print(f"[!] Alerta: Posible intento de Inyección SQL detectado desde {src_ip}")