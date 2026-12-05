import argparse
import os
import secrets

from flask import Flask

from api import api, classic
from blockchain import DEFAULT_DIFFICULTY, Blockchain
from identity import IdentityRegistry
from network import Node
from web import web

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def create_app(port: int = 5000, data_dir: str = None, difficulty: int = DEFAULT_DIFFICULTY) -> Flask:
    data_dir = data_dir or os.path.join(BASE_DIR, "data")
    os.makedirs(data_dir, exist_ok=True)

    node_id = f"NODE-{port}"
    registry = IdentityRegistry(data_dir)
    registry.ensure_validator(node_id)
    chain = Blockchain(registry, node_id, chain_file=os.path.join(data_dir, f"chain_{port}.json"),
                       difficulty=difficulty)
    node = Node(chain, registry, f"http://127.0.0.1:{port}",
                peers_file=os.path.join(data_dir, f"peers_{port}.json"))

    app = Flask(__name__)
    app.config["SECRET_KEY"] = secrets.token_hex(16)
    app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB evidence uploads
    app.config["NODE"] = node
    app.config["NODE_ID"] = node_id
    app.config["PORT"] = port
    app.register_blueprint(api)
    app.register_blueprint(classic)
    app.register_blueprint(web)
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run an EvidenceChain node")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--difficulty", type=int, default=DEFAULT_DIFFICULTY)
    args = parser.parse_args()
    application = create_app(args.port, difficulty=args.difficulty)
    print(f"EvidenceChain node NODE-{args.port} running at http://127.0.0.1:{args.port}")
    application.run(host="127.0.0.1", port=args.port, threaded=True, debug=False)
