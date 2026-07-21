import sys
import os
from dotenv import load_dotenv
from capture.sniffer import PacketSniffer
from engine.detector import DetectionEngine
from outputs.logger import AlertLogger

def main():
    print("===")
    print("Python IDS - Iniciando...")
    print("===")
    
    # 1. Cargamos las variables del archivo .env al sistema
    load_dotenv()
    
    # 2. Leemos el webhook de las variables de entorno. 
    # Si no existe, webhook_secret será None, lo cual nuestro AlertLogger sabe manejar.
    webhook_secret = os.getenv("DISCORD_WEBHOOK_URL")
    
    # 3. Inicializa el logger de alertas con el webhook de forma segura
    alert_logger = AlertLogger(webhook_url=webhook_secret)
    
    # 4. Inicializa el motor y le pasa el logger
    engine = DetectionEngine(logger=alert_logger)  
    
    # 5. Inicializa el sniffer pasándole SOLO el motor
    sniffer = PacketSniffer(engine=engine, interface=None)
    
    try:
        sniffer.start()
    except PermissionError:
        print("[!] Error de permisos: Necesitas ejecutar este script como Administrador/Root.")
        sys.exit(1)

if __name__ == "__main__":
    main()