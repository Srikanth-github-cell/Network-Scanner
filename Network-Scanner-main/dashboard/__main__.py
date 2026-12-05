import argparse
from .app import create_app

ap = argparse.ArgumentParser(description="Network Scanner dashboard")
ap.add_argument("--host", default="127.0.0.1",
                help="bind address (default 127.0.0.1; do NOT expose to untrusted networks)")
ap.add_argument("--port", type=int, default=5000)
a = ap.parse_args()
print(f"Dashboard: http://{a.host}:{a.port}")
create_app().run(host=a.host, port=a.port, threaded=True)
