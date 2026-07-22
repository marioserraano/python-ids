import sys
import os
from dotenv import load_dotenv
from capture.sniffer import PacketSniffer
from engine.detector import DetectionEngine
from outputs.logger import AlertLogger

def main():
    print("===")
    print("Python IDS - Initializing...")
    print("===")
    
    # 1. We load the environment variables from the .env file. This is where we can securely store the Discord webhook URL.
    load_dotenv()
    
    # 2. We read the webhook from the environment variables.
    # If it doesn't exist, webhook_secret will be None, which our AlertLogger knows how to handle.
    webhook_secret = os.getenv("DISCORD_WEBHOOK_URL")
    
    # 3. Initialize the alert logger with the webhook in a secure way
    alert_logger = AlertLogger(webhook_url=webhook_secret)
    
    # 4. Initialize the detection engine and pass the logger to it
    engine = DetectionEngine(logger=alert_logger)  
    
    # 5. Initialize the sniffer by passing it ONLY the engine
    sniffer = PacketSniffer(engine=engine, interface=None)
    
    try:
        sniffer.start()
    except PermissionError:
        print("[!] Permission Error: You need to run this script as Administrator/Root.")
        sys.exit(1)

if __name__ == "__main__":
    main()