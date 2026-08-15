import time

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

class DetectionEngine:
    def __init__(self, logger=None):
        """
        Initializes the detection engine.
        :param logger: Optional logger for alerts. If None, alerts will be printed to console.
        """
        print("[*] Detection engine initialized.")

        # Dictionary to track how many SYNs each IP sends
        self.syn_track = {}  
        self.SYN_THRESHOLD = 15 # If sends more than 15 SYNs quickly, it's a scan
        self.logger = logger

    def evaluate(self, packet):
        """
        Evaluates a packet against security signatures.
        """
        # Verify if the packet has the necessary layers
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return

        src_ip = packet[IP].src
        dst_port = packet[TCP].dport

        # SYN Scan Detection
        # SYN Scan detection
        flags = str(packet[TCP].flags)
        if "S" in flags:
            current_time = time.time()
            
            # Initialize IP if it doesn't exist, including an alert tracker
            if src_ip not in self.syn_track:
                self.syn_track[src_ip] = {'count': 1, 'first_seen': current_time, 'last_alert': 0}
            else:
                time_diff = current_time - self.syn_track[src_ip]['first_seen']
                
                # Reset counters if the time window has passed (keeping last_alert intact)
                if time_diff > 2.0:
                    self.syn_track[src_ip]['count'] = 1
                    self.syn_track[src_ip]['first_seen'] = current_time
                else:
                    self.syn_track[src_ip]['count'] += 1
                    
                    # Check if the threshold is exceeded
                    if self.syn_track[src_ip]['count'] > self.SYN_THRESHOLD:
                        
                        # Cooldown: Check if enough time has passed since the last alert
                        if current_time - self.syn_track[src_ip].get('last_alert', 0) > 10.0:
                            if self.logger:
                                self.logger.log_alert("SYN Scan", src_ip, dst_port, f"Detectado SYN Scan masivo desde {src_ip}")
                            else:
                                print(f"[!] Alerta: SYN Scan masivo detectado desde {src_ip}")
                            
                            # Update the timestamp of the last triggered alert
                            self.syn_track[src_ip]['last_alert'] = current_time
                        
                        # Reset the count for clean monitoring
                        self.syn_track[src_ip]['count'] = 1
                        self.syn_track[src_ip]['first_seen'] = current_time

        # SQL Injection Detection
        if packet.haslayer(Raw):
            payload_lower = packet[Raw].load.lower()
            if b"or 1=1" in payload_lower:
                if self.logger:
                    self.logger.log_alert("SQL Injection", src_ip, dst_port, f"SQL Injection detected from {src_ip}")
                else:
                    print(f"[!] Alert: SQL Injection detected from {src_ip}")