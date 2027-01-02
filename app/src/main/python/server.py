# Android bridge for the BenScan Flask application.
import os
import sys
import threading

from werkzeug.serving import make_server

_started = False
_server = None


def start(files_dir, port=5000):
    """Start Flask on localhost and return the actual bound port."""
    global _started, _server
    if _started and _server is not None:
        return int(_server.server_port)

    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)

    os.makedirs(files_dir, exist_ok=True)
    os.chdir(files_dir)
    os.environ["BENSCAN_DB"] = os.path.join(files_dir, "benscan_history.db")
    os.environ["BENSCAN_HOST"] = "127.0.0.1"

    import benscan_app

    last_error = None
    start_port = int(port)
    for candidate in range(start_port, start_port + 50):
        try:
            # make_server binds immediately; do not merely probe then close a socket.
            _server = make_server("127.0.0.1", candidate, benscan_app.app, threaded=True)
            break
        except OSError as exc:
            last_error = exc
    else:
        raise RuntimeError(
            f"BenScan could not bind a local port in {start_port}-{start_port + 49}: {last_error}"
        )

    threading.Thread(
        target=_server.serve_forever,
        daemon=True,
        name="BenScan-Flask",
    ).start()
    _started = True
    return int(_server.server_port)
