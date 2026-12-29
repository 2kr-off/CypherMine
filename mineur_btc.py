#!/usr/bin/env python3
"""Mineur Bitcoin pédagogique (CPU). Ne se connecte pas au réseau : aucun gain réel.

Usage : python3 mineur_btc.py [difficulte_en_bits]   (20 par défaut)
"""
import hashlib
import multiprocessing as mp
import struct
import sys
import time

LOT = 100_000


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def entete(version, prev_hex, merkle_hex, horodatage, bits):
    """76 premiers octets de l'en-tête de bloc (sans le nonce)."""
    return (struct.pack("<I", version)
            + bytes.fromhex(prev_hex)[::-1]
            + bytes.fromhex(merkle_hex)[::-1]
            + struct.pack("<II", horodatage, bits))


def chercher(args):
    base, debut, cible = args
    for nonce in range(debut, min(debut + LOT, 2**32)):
        h = dsha256(base + struct.pack("<I", nonce))
        if int.from_bytes(h, "little") <= cible:
            return nonce, h[::-1].hex()
    return None


def verifier():
    """Contrôle sur le bloc genesis de Bitcoin."""
    base = entete(1, "00" * 32,
                  "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
                  1231006505, 0x1d00ffff)
    h = dsha256(base + struct.pack("<I", 2083236893))[::-1].hex()
    assert h == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"


def miner(difficulte):
    base = entete(0x20000000, "00" * 32, "11" * 32, int(time.time()), 0x1d00ffff)
    cible = 2 ** (256 - difficulte) - 1
    coeurs = mp.cpu_count()
    print(f"Minage sur {coeurs} coeurs, difficulté {difficulte} bits (Ctrl+C pour arrêter)")

    depart = time.time()
    essais = 0
    with mp.Pool(coeurs) as pool:
        for debut in range(0, 2**32, LOT * coeurs):
            taches = [(base, debut + i * LOT, cible) for i in range(coeurs)]
            resultats = pool.map(chercher, taches)
            essais += LOT * coeurs
            vitesse = essais / (time.time() - depart)
            print(f"\r{vitesse / 1e6:.2f} MH/s", end="", flush=True)
            for r in resultats:
                if r:
                    print(f"\nTrouvé ! nonce={r[0]}\nhash={r[1]}")
                    return
    print("\nAucun nonce trouvé, relancez le programme.")


if __name__ == "__main__":
    verifier()
    try:
        miner(int(sys.argv[1]) if len(sys.argv) > 1 else 20)
    except KeyboardInterrupt:
        print("\nArrêt.")
