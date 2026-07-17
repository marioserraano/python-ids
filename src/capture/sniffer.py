from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

class PacketSniffer:
    def __init__(self, engine, interface=None):
        """
        Inicializa el sniffer.
        :param engine: Motor de detección.
        :param interface: Nombre de la interfaz de red (ej. 'eth0'). Si es None, usa la de por defecto.
        """
        self.interface = interface
        self.engine = engine

    def process_packet(self, packet):
        """
        Callback que se ejecuta por CADA paquete capturado.
        Debe ser extremadamente eficiente.
        """
        # Extrae IP origen, IP destino y el protocolo, y los imprime.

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

            self.engine.evaluate(packet)  # Llama al motor de detección para evaluar el paquete

    def start(self):
        """
        Inicia el bucle de captura de red.
        """
        print(f"[*] Iniciando captura de red en: {self.interface or 'Interfaz por defecto'}...")
        try:
            # Llama a la función sniff() de scapy.
            sniff(iface=self.interface, prn=self.process_packet, store=False)
        except KeyboardInterrupt:
            print("\n[*] Captura detenida por el usuario.")
        except Exception as e:
            print(f"[!] Error durante la captura: {e}")