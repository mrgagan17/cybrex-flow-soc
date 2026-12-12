import time
import threading
from modules.threat_detection import analyze_unprocessed_logs

class BackgroundSecurityScheduler(threading.Thread):
    def __init__(self, interval_seconds=10):
        super().__init__()
        self.interval = interval_seconds
        self.running = False
        self.daemon = True # Allows flask to exit cleanly
        
    def start_scheduler(self):
        self.running = True
        self.start()
        print("[SCHEDULER] Background Security Analysis thread started successfully.")
        
    def stop_scheduler(self):
        self.running = False
        print("[SCHEDULER] Background Security Analysis thread stopped.")
        
    def run(self):
        while self.running:
            try:
                # Poll database for new unprocessed logs
                processed_count = analyze_unprocessed_logs()
                if processed_count > 0:
                    print(f"[SCHEDULER] Successfully processed {processed_count} new log entry/entries.")
            except Exception as e:
                print(f"[SCHEDULER] Error during automated threat scanning loop: {e}")
                
            time.sleep(self.interval)

# Singleton scheduler reference
_global_scheduler = None

def start_background_jobs(interval=5):
    global _global_scheduler
    if _global_scheduler is None or not _global_scheduler.is_alive():
        _global_scheduler = BackgroundSecurityScheduler(interval_seconds=interval)
        _global_scheduler.start_scheduler()

def stop_background_jobs():
    global _global_scheduler
    if _global_scheduler:
        _global_scheduler.stop_scheduler()
