"""Inicia o MaxConnect:  python run.py [--config config.yaml] [--host 0.0.0.0] [--port 8650]"""
import argparse
import logging
import sys

import uvicorn

from maxconnect.api import create_app
from maxconnect.config import load_config


def main() -> None:
    ap = argparse.ArgumentParser(description="MaxConnect — monitoramento de link, segurança e infraestrutura")
    ap.add_argument("--config", default=None, help="caminho do config.yaml")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.debug else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", stream=sys.stdout)
    cfg = load_config(args.config)
    host = args.host or cfg["server"]["host"]
    port = args.port or cfg["server"]["port"]
    app = create_app(cfg)
    print(f"\n  MaxConnect rodando em http://{'localhost' if host in ('0.0.0.0', '127.0.0.1') else host}:{port}\n")
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
