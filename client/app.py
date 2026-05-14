from flask import Flask, request, jsonify, render_template
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
import requests, base64, os, json

app = Flask(__name__)
SERVER = os.getenv("SERVER_URL", "http://127.0.0.1:5000")

@app.route('/')
def index():
    try:
        clients = requests.get(f"{SERVER}/api/clients", timeout=3).json()
    except Exception:
        clients = []
    return render_template('client.html', clients=clients, server=SERVER)

@app.route('/api/send', methods=['POST'])
def send():
    """
    Chiffrement hybride AES + RSA :
    1. Recupere la cle publique RSA du destinataire depuis le serveur
    2. Genere une cle AES-256 aleatoire
    3. Chiffre le message avec AES-256-CBC
    4. Chiffre la cle AES avec RSA-2048
    5. Envoie le paquet au serveur
    """
    data      = request.get_json()
    sender    = data.get('from', '').strip()
    recipient = data.get('to', '').strip()
    msg_clair = data.get('message', '').strip()

    if not sender or not recipient or not msg_clair:
        return jsonify({"error": "Champs manquants"}), 400
    if sender == recipient:
        return jsonify({"error": "Expediteur et destinataire identiques"}), 400

    try:
        # ── Etape 1 : recuperer la cle publique RSA du destinataire ──
        r = requests.get(f"{SERVER}/api/pubkey/{recipient}", timeout=3)
        if r.status_code != 200:
            return jsonify({"error": f"Cle publique de {recipient} introuvable"}), 400
        pub_key = RSA.import_key(r.json()['key'])

        # ── Etape 2 : generer une cle AES-256 aleatoire ──────────────
        aes_key = get_random_bytes(32)  # 256 bits
        iv      = get_random_bytes(16)  # vecteur d'initialisation CBC

        # ── Etape 3 : chiffrer le message avec AES-256-CBC ───────────
        aes_cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        msg_enc    = aes_cipher.encrypt(pad(msg_clair.encode('utf-8'), AES.block_size))

        # ── Etape 4 : chiffrer la cle AES avec RSA-2048 ──────────────
        rsa_cipher  = PKCS1_OAEP.new(pub_key)
        aes_key_enc = rsa_cipher.encrypt(aes_key)

        # ── Etape 5 : construire le paquet et encoder en base64 ──────
        paquet = {
            "aes_key_enc": base64.b64encode(aes_key_enc).decode(),
            "iv"         : base64.b64encode(iv).decode(),
            "msg_enc"    : base64.b64encode(msg_enc).decode(),
        }
        paquet_b64 = base64.b64encode(json.dumps(paquet).encode('utf-8')).decode()

        # ── Etape 6 : envoyer au serveur ─────────────────────────────
        r2 = requests.post(
            f"{SERVER}/api/message",
            json={"from": sender, "to": recipient, "message": paquet_b64},
            timeout=3
        )
        if r2.status_code == 200:
            return jsonify({
                "success"        : True,
                "timestamp"      : r2.json().get("timestamp"),
                "aes_preview"    : base64.b64encode(msg_enc).decode()[:60] + "...",
                "rsa_preview"    : base64.b64encode(aes_key_enc).decode()[:60] + "...",
            }), 200

        return jsonify({"error": r2.json().get("error", "Erreur serveur")}), 400

    except requests.exceptions.ConnectionError:
        return jsonify({"error": "Impossible de joindre le serveur (port 5000)"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/inbox/<name>')
def inbox(name):
    try:
        r = requests.get(f"{SERVER}/api/messages/{name}", timeout=3)
        return jsonify(r.json()), r.status_code
    except requests.exceptions.ConnectionError:
        return jsonify({"error": "Impossible de joindre le serveur"}), 500

@app.route('/api/decrypt', methods=['POST'])
def decrypt():
    try:
        r = requests.post(f"{SERVER}/api/decrypt", json=request.get_json(), timeout=3)
        return jsonify(r.json()), r.status_code
    except requests.exceptions.ConnectionError:
        return jsonify({"error": "Impossible de joindre le serveur"}), 500

if __name__ == '__main__':
    print(f"\nClient AES+RSA demarre — serveur : {SERVER}")
    app.run(host='0.0.0.0', port=5001, debug=True)
