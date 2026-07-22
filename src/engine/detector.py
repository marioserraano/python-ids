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
        flags = packet[TCP].flags
        if flags == "S":
            current_time = time.time()
            
            # Initialize the IP in the dictionary if it doesn't exist
            if src_ip not in self.syn_track:
                self.syn_track[src_ip] = {'count': 1, 'first_seen': current_time}
            else:
                self.syn_track[src_ip]['count'] += 1
                
            # If it exceeds the threshold in less than 2 seconds, alert
            time_diff = current_time - self.syn_track[src_ip]['first_seen']
            if self.syn_track[src_ip]['count'] > self.SYN_THRESHOLD and time_diff < 2.0:
                # Check if the logger exists before using it
                if self.logger:
                    self.logger.log_alert("SYN Scan", src_ip, dst_port, f"Massive SYN Scan detected from {src_ip}")
                else:
                    print(f"[!] Alert: Massive SYN Scan detected from {src_ip}") # Console alert if no logger is provided
                
                # Reset the count after alerting to avoid repeated alerts for the same IP
                self.syn_track[src_ip] = {'count': 1, 'first_seen': current_time}

        # SQL Injection Detection
        if packet.haslayer(Raw):
            payload_lower = packet[Raw].load.lower()
            if b"or 1=1" in payload_lower:
                if self.logger:
                    self.logger.log_alert("SQL Injection", src_ip, dst_port, f"SQL Injection detected from {src_ip}")
                else:
                    print(f"[!] Alert: SQL Injection detected from {src_ip}")