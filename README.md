# Mini Messagerie Sécurisée

AES-256-GCM + RSA-2048 + Signature PSS | L2 Informatique — UPA/ESPA 2024-2025

## Installation

```bash
pip install cryptography
```

## Structure du projet

```
secure_msg/
 ├─ keygen.py      # Génération des clés RSA-2048
 ├─ load_keys.py   # Chargement des clés PEM
 ├─ encrypt.py     # Chiffrement AES-GCM + RSA-OAEP
 ├─ sign.py        # Signature RSA-PSS
 ├─ verify.py      # Vérification de signature
 ├─ decrypt.py     # Déchiffrement complet
 └─ main.py        # Interface CLI
```

## Utilisation (exemples CLI)

### 1. Générer les clés RSA

```bash
python main.py --action keygen
# → Clés générées : private.pem  public.pem
```

### 2. Envoyer un message (chiffrer + signer)

```bash
python main.py --action send --msg "Bonjour Bob" > msg.json
# → Fichier JSON avec 4 champs : enc_aes_key, nonce, ciphertext, signature
```

### 3. Recevoir un message (vérifier + déchiffrer)

```bash
python main.py --action receive --packet msg.json
# → Message reçu : Bonjour Bob
```

## Pipeline complet en une séquence

```bash
python main.py --action keygen
python main.py --action send --msg "Bonjour Bob" > msg.json
python main.py --action receive --packet msg.json
```

## Format du paquet JSON

```json
{
  "enc_aes_key": "<clé AES chiffrée RSA, Base64>",
  "nonce":       "<nonce AES-GCM 12 octets, Base64>",
  "ciphertext":  "<message chiffré AES-GCM, Base64>",
  "signature":   "<signature RSA-PSS, Base64>"
}
```

## Justifications des choix techniques

| Choix | Justification |
|---|---|
| **AES-256-GCM** | Chiffrement authentifié : confidentialité + intégrité en une seule primitive. Le tag GCM détecte toute modification. |
| **RSA-2048 + OAEP** | RSA seul ne peut chiffrer que ~190 octets — il chiffre uniquement la clé AES. OAEP résiste aux attaques à texte clair choisi. |
| **RSA-PSS** | Plus sûr que PKCS#1 v1.5 grâce au sel aléatoire. Garantit authenticité, intégrité et non-répudiation. |
| **Vérifier avant déchiffrer** | Évite les oracle attacks : tout paquet non authentifié est rejeté immédiatement. |
| **Chiffrement hybride** | AES est rapide pour les données ; RSA sécurise l'échange de clé. Même principe que TLS. |

## Tests d'attaque documentés

### Attaque 1 — Corruption du ciphertext
Modifiez un caractère dans le champ `"ciphertext"` du JSON, puis lancez `receive`.  
**Résultat :** `cryptography.exceptions.InvalidTag` → AES-GCM détecte la corruption via son tag d'authentification.

### Attaque 2 — Falsification de signature
Modifiez un caractère dans le champ `"signature"` du JSON, puis lancez `receive`.  
**Résultat :** `ValueError: Signature invalide — message rejeté.` → rejeté avant tout déchiffrement.

### Attaque 3 — Replay Attack
Renvoyez deux fois le même `msg.json` → ça fonctionne (vulnérabilité).  
**Contre-mesure :** ajouter un champ `timestamp` + un cache des nonces déjà reçus côté destinataire.

### Attaque 4 — Écoute réseau
Capturez le trafic avec Wireshark pendant l'échange.  
**Résultat :** le JSON ne contient que des données Base64 — aucun texte clair visible.