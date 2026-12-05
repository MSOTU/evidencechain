
from flask import Blueprint, current_app, jsonify, request

from blockchain import ValidationError

api = Blueprint("api", __name__, url_prefix="/api")


def node():
    return current_app.config["NODE"]


def error(message, status=400):
    return jsonify({"error": message}), status


@api.get("/chain")
def get_chain():
    bc = node().blockchain
    with bc.lock:
        return jsonify({"chain": bc.chain, "length": len(bc.chain)})


@api.get("/validate")
def validate():
    valid, errors = node().blockchain.validate_chain()
    return jsonify({"valid": valid, "errors": errors})


@api.get("/pending")
def pending():
    return jsonify({"pending": node().blockchain.pending})


@api.post("/transactions")
def submit_transaction():
    tx = request.get_json(silent=True)
    if tx is None:
        return error("Body must be JSON")
    try:
        block_index = node().blockchain.add_transaction(tx)
    except ValidationError as e:
        return error(str(e))
    return jsonify({"message": f"Transaction accepted, will be added to block {block_index}",
                    "tx_id": tx["tx_id"]}), 201


@api.post("/mine")
def mine():
    try:
        block = node().blockchain.mine_block()
    except ValidationError as e:
        return error(str(e))
    node().broadcast_new_block()  # lock already released here
    return jsonify({"message": "New block sealed", "block": block}), 201


@api.get("/evidence")
def list_evidence():
    st = node().blockchain.state()
    return jsonify({"evidence": [{k: v for k, v in e.items() if k != "history"} for e in st.values()]})


@api.get("/evidence/<evidence_id>")
def get_evidence(evidence_id):
    ev = node().blockchain.state().get(evidence_id)
    if ev is None:
        return error("Evidence not found", 404)
    return jsonify(ev)


@api.get("/participants")
def participants():
    node().registry.reload()
    return jsonify({"participants": node().registry.all(), "validators": list(node().registry.validators())})


@api.get("/nodes")
def list_nodes():
    return jsonify({"self": node().self_url, "peers": sorted(node().peers)})


@api.post("/nodes/register")
def register_nodes():
    body = request.get_json(silent=True) or {}
    nodes = body.get("nodes")
    if not nodes or not isinstance(nodes, list):
        return error("Provide a list in 'nodes'")
    added = []
    try:
        for n in nodes:
            added.append(node().add_peer(n, announce=body.get("announce", True)))
    except ValueError as e:
        return error(str(e))
    return jsonify({"message": "Peers added", "peers": sorted(node().peers), "added": added}), 201


@api.get("/nodes/resolve")
def resolve():
    replaced, report = node().resolve()
    return jsonify({"replaced": replaced, "report": report, "length": len(node().blockchain.chain)})


@api.post("/demo/tamper")
def tamper():
    body = request.get_json(silent=True) or {}
    try:
        block = node().blockchain.tamper(int(body.get("block_index", 1)), rehash=bool(body.get("rehash", False)))
    except (ValidationError, ValueError) as e:
        return error(str(e))
    return jsonify({"message": f"Block {block['index']} tampered", "block": block})



classic = Blueprint("classic", __name__)


@classic.get("/chain")
def classic_chain():
    return get_chain()


@classic.get("/mine")
def classic_mine():
    return mine()


@classic.get("/transactions/get")
def classic_transactions():
    return jsonify({"transactions": node().blockchain.pending})


@classic.get("/nodes/get")
def classic_nodes():
    return jsonify({"nodes": sorted(node().peers)})


@classic.post("/nodes/register")
def classic_register():

    raw = request.form.get("nodes")
    if raw is None:
        body = request.get_json(silent=True) or {}
        raw = body.get("nodes")
    if isinstance(raw, str):
        raw = [n for n in raw.replace(" ", "").split(",") if n]
    if not raw:
        return error("Error: Please supply a valid list of nodes")
    try:
        for n in raw:
            node().add_peer(n)
    except ValueError as e:
        return error(str(e))
    return jsonify({"message": "Nodes have been added", "total_nodes": sorted(node().peers)}), 200


@classic.get("/nodes/resolve")
def classic_resolve():
    return resolve()
