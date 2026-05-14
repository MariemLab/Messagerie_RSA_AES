from flask import Flask, request, jsonify, render_template
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import unpad
import json, os, base64
from datetime import datetime

app = Flask(__name__)

# ── Clients enregistres dans le code ──────────────────────────
CLIENTS      = ["Alice", "Bob", "Charlie"]
private_keys = {}   # cles privees RSA (pour dechiffrer la cle AES)
public_keys  = {}   # cles publiques RSA (envoyees aux clients)
messages     = {}   # messages chiffres stockes

KEYS_DIR     = os.path.join(os.path.dirname(__file__), "keys")
HISTORY_FILE = os.path.join(os.path.dirname(__file__), "messages.json")

# ── Generer ou charger les cles RSA au demarrage ──────────────
def init():
    os.makedirs(KEYS_DIR, exist_ok=True)
    for name in CLIENTS:
        priv_path = os.path.join(KEYS_DIR, f"{name}_private.pem")
        pub_path  = os.path.join(KEYS_DIR, f"{name}_public.pem")
        if os.path.exists(priv_path):
            with open(priv_path, "rb") as f:
                private_keys[name] = RSA.import_key(f.read())
            with open(pub_path, "rb") as f:
                public_keys[name]  = RSA.import_key(f.read())
            print(f"  [{name}] cles RSA chargees")
        else:
            key = RSA.generate(2048)
            private_keys[name] = key
            public_keys[name]  = key.publickey()
            with open(priv_path, "wb") as f: f.write(key.export_key())
            with open(pub_path,  "wb") as f: f.write(key.publickey().export_key())
            print(f"  [{name}] cles RSA generees")

    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE) as f:
            messages.update(json.load(f))

def save():
    with open(HISTORY_FILE, "w") as f:
        json.dump(messages, f, indent=2, ensure_ascii=False)

init()

# ── API ───────────────────────────────────────────────────────

@app.route('/api/clients')
def api_clients():
    return jsonify(CLIENTS)

@app.route('/api/pubkey/<name>')
def api_pubkey(name):
    if name not in public_keys:
        return jsonify({"error": "Client inconnu"}), 404
    return jsonify({"key": public_keys[name].export_key().decode()}), 200

@app.route('/api/message', methods=['POST'])
def api_post_message():
    """Recoit et stocke un message chiffre (AES+RSA)."""
    data = request.get_json()
    to   = data.get('to')
    frm  = data.get('from')
    msg  = data.get('message')   # paquet chiffre en base64

    if not to or not frm or not msg:
        return jsonify({"error": "Champs manquants"}), 400
    if to not in CLIENTS or frm not in CLIENTS:
        return jsonify({"error": "Client inconnu"}), 400

    if to not in messages:
        messages[to] = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    messages[to].append({
        "from"     : frm,
        "to"       : to,
        "message"  : msg,
        "timestamp": ts
    })
    save()
    return jsonify({"success": True, "timestamp": ts}), 200

@app.route('/api/messages/<name>')
def api_get_messages(name):
    if name not in CLIENTS:
        return jsonify({"error": "Client inconnu"}), 404
    return jsonify(messages.get(name, [])), 200

@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    """
    Dechiffrement hybride AES + RSA :
    Etape 1 : dechiffre la cle AES avec la cle privee RSA du destinataire
    Etape 2 : dechiffre le message avec la cle AES
    """
    data       = request.get_json()
    recipient  = data.get('recipient')
    paquet_b64 = data.get('message')

    if recipient not in private_keys:
        return jsonify({"error": "Client inconnu"}), 404

    try:
        # Decoder le paquet JSON
        paquet = json.loads(base64.b64decode(paquet_b64).decode('utf-8'))

        aes_key_enc = base64.b64decode(paquet['aes_key_enc'])
        iv          = base64.b64decode(paquet['iv'])
        msg_enc     = base64.b64decode(paquet['msg_enc'])

        # Etape 1 : RSA dechiffre la cle AES
        rsa_cipher = PKCS1_OAEP.new(private_keys[recipient])
        aes_key    = rsa_cipher.decrypt(aes_key_enc)

        # Etape 2 : AES dechiffre le message
        aes_cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        msg_clair  = unpad(aes_cipher.decrypt(msg_enc), AES.block_size)

        return jsonify({"decrypted": msg_clair.decode('utf-8')}), 200

    except Exception as e:
        return jsonify({"error": f"Echec dechiffrement : {str(e)}"}), 400

# ── Page monitoring serveur ───────────────────────────────────
@app.route('/')
def index():
    stats = {n: len(messages.get(n, [])) for n in CLIENTS}
    return render_template('server.html', clients=CLIENTS, stats=stats)

if __name__ == '__main__':
    print("\nServeur RSA+AES demarre — clients:", CLIENTS)
    app.run(host='0.0.0.0', port=5000, debug=True)
