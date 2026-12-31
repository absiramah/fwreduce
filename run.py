import argparse, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fwreduce.server import serve
ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--no-browser", action="store_true")
a = ap.parse_args()
serve(a.host, a.port, not a.no_browser)
