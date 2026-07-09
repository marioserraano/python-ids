import sys
from capture.sniffer import PacketSniffer

def main():
    print("===")
    print("Python IDS - Iniciando...")
    print("===")
    
    # En Windows suele coger la interfaz activa por defecto si le pasamos None.
    # En Linux, puede que necesites especificarla, ej: interface="eth0" o "wlan0"
    sniffer = PacketSniffer(interface=None)
    
    try:
        sniffer.start()
    except PermissionError:
        print("[!] Error de permisos: Necesitas ejecutar este script como Administrador/Root.")
        sys.exit(1)

if __name__ == "__main__":
    main()