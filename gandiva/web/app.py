"""Application factory and local-only development entry point."""

from pathlib import Path
import secrets
from typing import Any

from flask import Flask

from gandiva import DETECTION_MATRIX_VERSION
from gandiva.web.scan_manager import ScanManager

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8834


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Create the Gandiva Web UI application without starting a server."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_mapping(
        SECRET_KEY=secrets.token_hex(32),
        GANDIVA_SCAN_HISTORY_LIMIT=10,
        GANDIVA_REPORT_DIR=Path("outputs/reports/web"),
        GANDIVA_BIND_HOST=DEFAULT_HOST,
        GANDIVA_BIND_PORT=DEFAULT_PORT,
        GANDIVA_MATRIX_VERSION=DETECTION_MATRIX_VERSION,
        GANDIVA_RULE_COUNT=120,
    )
    if config:
        app.config.update(config)
    app.extensions["gandiva_scan_manager"] = app.config.get("GANDIVA_SCAN_MANAGER") or ScanManager(
        max_scans=int(app.config["GANDIVA_SCAN_HISTORY_LIMIT"]),
        report_dir=Path(app.config["GANDIVA_REPORT_DIR"]),
    )
    from gandiva.web.routes import web
    app.register_blueprint(web)
    return app


def main() -> None:
    """Run the synchronous development UI on every IPv4 interface."""
    app = create_app()
    host = str(app.config["GANDIVA_BIND_HOST"])
    port = int(app.config["GANDIVA_BIND_PORT"])
    print(f"Gandiva Web UI listening on:\n\n{host}:{port}\n")
    print(f"Remote users must browse to the server's reachable interface IP, for example:\n"
          f"http://<SERVER-IP>:{port}\n")
    print("Development/demo configuration: Gandiva is listening on all interfaces and "
          "does not currently enforce authentication. Use only on trusted networks.\n")
    app.run(host=host, port=port, debug=False, threaded=False)


if __name__ == "__main__":
    main()
