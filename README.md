# Messagerie Sécurisée RSA + AES

## Présentation

Ce projet présente une application de messagerie sécurisée développée avec Flask et Python en utilisant un chiffrement hybride basé sur RSA-2048 et AES-256-CBC.

L’application permet à plusieurs clients d’échanger des messages chiffrés via un serveur Flask. AES chiffre le contenu des messages tandis que RSA protège l’échange de la clé AES.

---

# Composants

## Serveur

Le serveur Flask gère :

* les clés RSA publiques et privées
* le stockage des messages chiffrés
* la distribution des clés publiques
* les demandes de déchiffrement

Le serveur stocke uniquement des messages chiffrés et ne peut pas accéder au contenu en clair des communications.

---

## Client

### Étape 1 — Récupération de la clé publique

Le client demande au serveur la clé publique RSA du destinataire.

```
public_key = client.get_public_key(recipient)
```

---

### Étape 2 — Génération de la clé AES

Le client génère :

* une clé AES-256
* un vecteur d’initialisation aléatoire (IV)

```
aes_key = os.urandom(32)
iv = os.urandom(16)
```

---

### Étape 3 — Chiffrement du message

Le message est chiffré avec AES-256-CBC.

```
encrypted_message = aes_encrypt(message, aes_key, iv)
```

---

### Étape 4 — Chiffrement de la clé AES avec RSA

La clé AES est chiffrée avec la clé publique RSA du destinataire.

```
encrypted_key = rsa_encrypt(aes_key, public_key)
```

---

### Étape 5 — Envoi des données chiffrées

La clé AES chiffrée, l’IV et le message chiffré sont envoyés au serveur Flask.

```
client.send_message(encrypted_key, iv, encrypted_message)
```

---

### Étape 6 — Déchiffrement du message

Le destinataire :

1. déchiffre la clé AES avec sa clé privée RSA
2. déchiffre le message avec AES

```
aes_key = rsa_decrypt(encrypted_key, private_key)
message = aes_decrypt(encrypted_message, aes_key, iv)
```

---

# Exécution du projet

## Lancer le serveur

```
cd server
python app.py
```

---

## Lancer le client

```
cd client
python app.py
```

---

# Fonctionnalités de sécurité

* Chiffrement des messages avec AES-256
* Protection des clés avec RSA-2048
* Clé AES unique pour chaque message
* Messages stockés sous forme chiffrée
