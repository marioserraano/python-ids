from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

class PacketSniffer:
    def __init__(self, engine, interface=None):
        """
        Initializes the sniffer.
        :param engine: Detection engine.
        :param interface: Network interface name (e.g., 'eth0'). If None, uses the default one.
        """
        self.interface = interface
        self.engine = engine

    def process_packet(self, packet):
        """
        Callback that is executed for EACH captured packet.
        Must be extremely efficient.
        """
        # Extract source IP, destination IP and protocol, and print them.

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            if packet.haslayer(TCP):
                protocol = "TCP"
            elif packet.haslayer(UDP):
                protocol = "UDP"
            else:
                protocol = "Other"

            self.engine.evaluate(packet)  # Call the detection engine to evaluate the packet

    def start(self):
        """
        Starts the network capture loop.
        """
        print(f"[*] Starting network capture on: {self.interface or 'Default Interface'}...")
        try:
            # Call the sniff() function from scapy.
            sniff(iface=self.interface, prn=self.process_packet, store=False)
        except KeyboardInterrupt:
            print("\n[*] Capture stopped by the user.")
        except Exception as e:
            print(f"[!] Error during capture: {e}")