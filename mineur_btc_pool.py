#!/usr/bin/env python3
"""Mineur Bitcoin CPU (Stratum v1).

Usage : python3 mineur_btc_pool.py VOTRE_ADRESSE_BTC [hote] [port]
Par défaut : solo.ckpool.org:3333 (minage solo, gain seulement si vous trouvez un bloc).
"""
import hashlib
import json
import multiprocessing as mp
import select
import socket
import struct
import sys
import time

LOT = 100_000
DIFF1 = 0xFFFF << 208


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def chercher(args):
    base, debut, cible = args
    trouves = []
    for nonce in range(debut, min(debut + LOT, 2**32)):
        h = dsha256(base + struct.pack("<I", nonce))
        if h[28:] == b"\0\0\0\0" or cible > DIFF1:
            if int.from_bytes(h, "little") <= cible:
                trouves.append(nonce)
                if len(trouves) >= 5:
                    break
    return trouves


def construire_entete(travail, extranonce1, extranonce2):
    _, prev, cb1, cb2, branches, version, nbits, ntime = travail[:8]
    racine = dsha256(bytes.fromhex(cb1 + extranonce1 + extranonce2 + cb2))
    for b in branches:
        racine = dsha256(racine + bytes.fromhex(b))
    p = bytes.fromhex(prev)
    p = b"".join(p[i:i + 4][::-1] for i in range(0, 32, 4))
    return (bytes.fromhex(version)[::-1] + p + racine
            + bytes.fromhex(ntime)[::-1] + bytes.fromhex(nbits)[::-1])


class Pool:
    def __init__(self, hote, port, adresse):
        self.sock = socket.create_connection((hote, port), timeout=30)
        self.tampon = b""
        self.adresse = adresse
        self.difficulte = 1.0
        self.travail = None
        self.extranonce1 = None
        self.taille_en2 = 4
        self.envoyer(1, "mining.subscribe", ["mineur-py/1.0"])
        self.envoyer(2, "mining.authorize", [adresse, "x"])

    def envoyer(self, ident, methode, params):
        msg = {"id": ident, "method": methode, "params": params}
        self.sock.sendall((json.dumps(msg) + "\n").encode())

    def lire(self, attente=0):
        while select.select([self.sock], [], [], attente)[0]:
            recu = self.sock.recv(4096)
            if not recu:
                raise ConnectionError("le pool a fermé la connexion")
            self.tampon += recu
            attente = 0
        *lignes, self.tampon = self.tampon.split(b"\n")
        for ligne in lignes:
            self.traiter(json.loads(ligne))

    def traiter(self, m):
        methode = m.get("method")
        if methode == "mining.notify":
            self.travail = m["params"]
            print("\nNouveau travail :", self.travail[0])
        elif methode == "mining.set_difficulty":
            self.difficulte = m["params"][0]
            print("\nDifficulté du pool :", self.difficulte)
        elif m.get("id") == 1:
            _, self.extranonce1, self.taille_en2 = m["result"]
        elif m.get("id") == 2:
            if not m.get("result"):
                sys.exit(f"Adresse refusée : {m.get('error')}")
        elif m.get("id") == 4:
            print("\nPart acceptée !" if m.get("result") else f"\nPart refusée : {m.get('error')}")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    adresse = sys.argv[1]
    hote = sys.argv[2] if len(sys.argv) > 2 else "solo.ckpool.org"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 3333
    pool = Pool(hote, port, adresse)
    while not (pool.travail and pool.extranonce1 is not None):
        pool.lire(1)

    coeurs = mp.cpu_count()
    compteur = 0
    with mp.Pool(coeurs) as procs:
        while True:
            travail = pool.travail
            compteur += 1
            en2 = compteur.to_bytes(pool.taille_en2, "big").hex()
            base = construire_entete(travail, pool.extranonce1, en2)
            for debut in range(0, 2**32, LOT * coeurs):
                t0 = time.time()
                cible = int(DIFF1 / pool.difficulte)
                taches = [(base, debut + i * LOT, cible) for i in range(coeurs)]
                for trouves in procs.map(chercher, taches):
                    for nonce in trouves:
                        pool.envoyer(4, "mining.submit",
                                     [adresse, travail[0], en2, travail[7], f"{nonce:08x}"])
                print(f"\r{LOT * coeurs / (time.time() - t0) / 1e6:.2f} MH/s", end="", flush=True)
                pool.lire()
                if pool.travail is not travail:
                    break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nArrêt.")
    except (OSError, ConnectionError) as e:
        sys.exit(f"\nErreur réseau : {e}")
