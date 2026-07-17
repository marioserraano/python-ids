import sys
from capture.sniffer import PacketSniffer
from engine.detector import DetectionEngine

def main():
    print("===")
    print("Python IDS - Iniciando...")
    print("===")
    
    engine = DetectionEngine()  # Inicializa el motor de detección
    # En Windows suele coger la interfaz activa por defecto si le pasamos None.
    # En Linux, puede que necesites especificarla, ej: interface="eth0" o "wlan0"
    sniffer = PacketSniffer(engine=engine, interface=None)
    
    try:
        sniffer.start()
    except PermissionError:
        print("[!] Error de permisos: Necesitas ejecutar este script como Administrador/Root.")
        sys.exit(1)

if __name__ == "__main__":
    main()