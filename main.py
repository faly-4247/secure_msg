# main.py
import argparse, json
from keygen import generate_rsa_keys
from encrypt import encrypt_message
from decrypt import decrypt_message
from sign import sign_message
from load_keys import load_private, load_public

p = argparse.ArgumentParser(description='Mini Messagerie Sécurisée — AES-256-GCM + RSA-2048')
p.add_argument('--action', choices=['keygen', 'send', 'receive'], required=True,
               help='keygen: génère les clés | send: chiffre+signe | receive: vérifie+déchiffre')
p.add_argument('--msg',    help='Message à envoyer (action=send)')
p.add_argument('--packet', help='Fichier JSON reçu (action=receive)')
args = p.parse_args()

if args.action == 'keygen':
    generate_rsa_keys()

elif args.action == 'send':
    if not args.msg:
        p.error('--msg requis pour send')
    priv = load_private('private.pem')
    pub  = load_public('public.pem')

    # Chiffrement hybride
    pkt = encrypt_message(args.msg, pub)

    # Signature du paquet chiffré
    raw = json.dumps(
        {k: pkt[k] for k in ["enc_aes_key", "nonce", "ciphertext"]}
    ).encode()
    pkt['signature'] = sign_message(raw, priv)

    print(json.dumps(pkt, indent=2))

elif args.action == 'receive':
    if not args.packet:
        p.error('--packet requis pour receive')
    priv = load_private('private.pem')
    pub  = load_public('public.pem')
    with open(args.packet) as f:
        pkt = json.load(f)
    print('Message reçu :', decrypt_message(pkt, priv, pub))