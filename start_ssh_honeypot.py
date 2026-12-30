"""Start optional localhost-only SSH honeypot on 127.0.0.1:2222."""
import time
from backend.ssh_honeypot import SSHHoneypot
from backend.database import init_db, add_event

if __name__ == "__main__":
    init_db()
    service = SSHHoneypot("127.0.0.1", 2222)
    service.start()
    add_event("system", "Local SSH honeypot requested on 127.0.0.1:2222",
              "127.0.0.1", "system", "low", {})
    print("PHANTOM SSH honeypot listening on 127.0.0.1:2222. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        service.running = False
        print("Stopped.")
