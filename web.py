"""
web.py  -  Owner: Member 2 (Security & Interface Lead)

Browser interface. Every action is signed with the private key of the
participant chosen in "Acting as", so the ledger always knows WHO did WHAT.
"""
from datetime import datetime

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

import crypto_utils as cu
from blockchain import ValidationError, make_transaction, new_evidence_id
from identity import ROLES

web = Blueprint("web", __name__)


# ---------------------------------------------------------------- helpers
def node():
    return current_app.config["NODE"]


def current_user():
    reg = node().registry
    pid = session.get("acting_as")
    if not pid or reg.get(pid) is None:
        pid = reg.all()[0]["id"]
        session["acting_as"] = pid
    return reg.get(pid)


def submit(tx_type, evidence_id, data):
    """Sign as the current user and add to the pending pool. Returns True on success."""
    user = current_user()
    try:
        tx = make_transaction(node().registry, tx_type, evidence_id, user["id"], data)
        block_index = node().blockchain.add_transaction(tx)
        flash(f"{tx_type} signed by {user['name']} and queued for block #{block_index}. "
              f"Seal a block to make it permanent.", "ok")
        return True
    except ValidationError as e:
        flash(f"Rejected: {e}", "error")
        return False


@web.app_template_filter("ts")
def format_timestamp(value):
    try:
        return datetime.fromtimestamp(float(value)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return value


@web.app_template_filter("short")
def short_hash(value, n=12):
    value = str(value or "")
    return value if len(value) <= n else value[:n] + "…"


@web.app_context_processor
def inject_globals():
    reg = node().registry
    bc = node().blockchain
    return {
        "me": current_user(),
        "participants": reg.all(),
        "people": {p["id"]: p for p in reg.all()},
        "node_id": current_app.config["NODE_ID"],
        "pending_count": len(bc.pending),
        "roles": ROLES,
    }


# ---------------------------------------------------------------- identity
@web.post("/act-as")
def act_as():
    pid = request.form.get("participant")
    if node().registry.get(pid):
        session["acting_as"] = pid
        flash(f"Now acting as {node().registry.get(pid)['name']}", "ok")
    return redirect(request.referrer or url_for("web.dashboard"))


# ---------------------------------------------------------------- dashboard
@web.get("/")
def dashboard():
    bc = node().blockchain
    valid, errors = bc.validate_chain()
    state = bc.state()
    return render_template(
        "dashboard.html",
        chain_length=len(bc.chain),
        valid=valid,
        errors=errors,
        evidence_count=len(state),
        last_block=bc.last_block,
        pending=bc.pending,
        peers=sorted(node().peers),
        difficulty=bc.difficulty,
    )


@web.post("/mine")
def mine():
    try:
        block = node().blockchain.mine_block()
        node().broadcast_new_block()
        flash(f"Block #{block['index']} sealed by {block['validator']}: nonce {block['nonce']}, "
              f"hash {block['hash'][:16]}… ({block['mining_seconds']} s)", "ok")
    except ValidationError as e:
        flash(str(e), "error")
    return redirect(request.referrer or url_for("web.dashboard"))


# ---------------------------------------------------------------- evidence
@web.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        upload = request.files.get("file")
        case_id = request.form.get("case_id", "").strip()
        description = request.form.get("description", "").strip()
        location = request.form.get("location", "").strip()
        if not upload or not upload.filename:
            flash("Choose the evidence file to fingerprint", "error")
            return render_template("register.html", form=request.form)
        file_hash = cu.sha256_file(upload.stream)
        evidence_id = new_evidence_id()
        ok = submit("REGISTER", evidence_id, {
            "case_id": case_id,
            "description": description,
            "location": location,
            "file_name": upload.filename,
            "file_hash": file_hash,
        })
        if ok:
            return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))
        return render_template("register.html", form=request.form)
    return render_template("register.html", form={})


@web.get("/evidence")
def evidence_list():
    items = sorted(node().blockchain.state().values(), key=lambda e: e["history"][0]["tx"]["timestamp"],
                   reverse=True)
    return render_template("evidence_list.html", items=items)


@web.get("/evidence/<evidence_id>")
def evidence_detail(evidence_id):
    ev = node().blockchain.state().get(evidence_id)
    if ev is None:
        flash("Evidence not found", "error")
        return redirect(url_for("web.evidence_list"))
    return render_template("evidence_detail.html", ev=ev)


@web.post("/evidence/<evidence_id>/transfer")
def transfer(evidence_id):
    submit("TRANSFER", evidence_id, {
        "to": request.form.get("to", ""),
        "reason": request.form.get("reason", "").strip(),
    })
    return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))


@web.post("/evidence/<evidence_id>/analyze")
def analyze(evidence_id):
    submit("ANALYZE", evidence_id, {
        "findings": request.form.get("findings", "").strip(),
        "tool": request.form.get("tool", "").strip(),
    })
    return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))


@web.post("/evidence/<evidence_id>/verify")
def verify(evidence_id):
    ev = node().blockchain.state().get(evidence_id)
    upload = request.files.get("file")
    if ev is None or not upload or not upload.filename:
        flash("Choose the file you want to check", "error")
        return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))
    submitted = cu.sha256_file(upload.stream)
    match = submitted == ev["file_hash"]
    if match:
        flash("INTACT: the file's SHA-256 matches the fingerprint recorded at collection.", "ok")
    else:
        flash("MODIFIED: the file's SHA-256 does NOT match the recorded fingerprint.", "error")
    submit("VERIFY", evidence_id, {"submitted_hash": submitted, "file_name": upload.filename, "match": match})
    return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))


# ---------------------------------------------------------------- explorer
@web.get("/explorer")
def explorer():
    bc = node().blockchain
    valid, errors = bc.validate_chain()
    bad_blocks = set()
    for e in errors:
        if e.startswith("Block "):
            try:
                bad_blocks.add(int(e.split()[1].rstrip(":")))
            except ValueError:
                pass
    return render_template("explorer.html", chain=list(reversed(bc.chain)), valid=valid, errors=errors,
                           bad_blocks=bad_blocks, validators=node().registry.validators())


@web.post("/explorer/tamper")
def tamper():
    try:
        idx = int(request.form.get("block_index", 1))
        node().blockchain.tamper(idx, rehash=request.form.get("rehash") == "on")
        flash(f"Block #{idx} was edited directly in storage (simulated insider attack). "
              f"Look at the validation result.", "error")
    except (ValidationError, ValueError) as e:
        flash(str(e), "error")
    return redirect(url_for("web.explorer"))


# ---------------------------------------------------------------- network
@web.get("/network")
def network():
    return render_template("network.html", self_url=node().self_url, peers=sorted(node().peers),
                           report=session.pop("sync_report", None))


@web.post("/network/add")
def network_add():
    try:
        url = node().add_peer(request.form.get("address", ""))
        flash(f"Peer {url} added (and told about us)", "ok")
    except ValueError as e:
        flash(str(e), "error")
    return redirect(url_for("web.network"))


@web.post("/network/sync")
def network_sync():
    replaced, report = node().resolve()
    session["sync_report"] = report
    flash("Chain replaced with the longest valid chain from the network" if replaced
          else "Our chain was kept", "ok")
    return redirect(url_for("web.network"))


# ---------------------------------------------------------------- participants
@web.route("/participants", methods=["GET", "POST"])
def participants_page():
    reg = node().registry
    if request.method == "POST":
        try:
            p = reg.add_participant(request.form.get("name", ""), request.form.get("role", ""))
            flash(f"{p['name']} enrolled with a new ECDSA key pair ({p['address'][:14]}…)", "ok")
        except ValueError as e:
            flash(str(e), "error")
        return redirect(url_for("web.participants_page"))
    reg.reload()
    return render_template("participants.html", validators=reg.validators())
