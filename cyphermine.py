#!/usr/bin/env python3
"""CypherMine : application. Rien ne demarre sans un clic sur Demarrer."""
import hashlib
import json
import multiprocessing as mp
import select
import socket
import struct
import sys
import time
import queue
import threading
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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



journal = queue.Queue()
arret = threading.Event()


def print(*textes, **_):
    journal.put(" ".join(str(t) for t in textes))


def miner(adresse):
    pool = None
    try:
        pool = Pool("solo.ckpool.org" if not HOTE else HOTE, PORT, adresse)
        while not arret.is_set() and not (pool.travail and pool.extranonce1 is not None):
            pool.lire(1)
        coeurs = max(1, mp.cpu_count() - 1)
        compteur = 0
        with mp.Pool(coeurs) as procs:
            while not arret.is_set():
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
                    print(f"\r{LOT * coeurs / (time.time() - t0) / 1e6:.2f} MH/s")
                    pool.lire()
                    if arret.is_set() or pool.travail is not travail:
                        break
    except (Exception, SystemExit) as e:
        print("Erreur :", e)
    finally:
        if pool:
            pool.sock.close()
    print("Minage arrete.")


HOTE, PORT = "", 3333



# --- Telecommande (reseau local, activee uniquement depuis le PC) ---
etat = {"actif": False, "vitesse": "0.00 MH/s", "adresse": "", "journal": []}
commandes = queue.Queue()
CODE_ACCES = f"{secrets.randbelow(10**8):08d}"
echecs = [0]

PAGE = """<!doctype html><html lang=fr><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=apple-mobile-web-app-capable content=yes>
<meta name=apple-mobile-web-app-title content=CypherMine><title>CypherMine</title>
<style>body{background:#050806;color:#f1f7f3;font:16px system-ui;padding:20px;max-width:460px;margin:auto}
input,button,a{box-sizing:border-box;display:block;width:100%;padding:14px;margin:8px 0;border-radius:12px;font-size:16px;text-align:center;text-decoration:none}
input{background:#0c120f;color:#fff;border:1px solid #1c2a22}button,a{background:#35ff7a;color:#02160a;border:0;font-weight:700}
#v{font-size:40px;color:#35ff7a;text-align:center}pre{white-space:pre-wrap;color:#93a69b;overflow-wrap:anywhere}</style>
<h1>CypherMine</h1><input id=c inputmode=numeric placeholder="Code affiche sur le PC">
<div id=v>--</div><button onclick="appel('/demarrer','POST')">Demarrer</button><button onclick="appel('/pause','POST')">Pause</button>
<h3>Solde de l'adresse</h3><p id=s>--</p><button onclick=solde()>Actualiser le solde</button>
<h3>Envoyer des bitcoins</h3><input id=d placeholder="Adresse du destinataire"><a href=# onclick="this.href='bitcoin:'+encodeURIComponent(d.value.trim())">Ouvrir mon portefeuille</a>
<pre id=j></pre><script>
const $=i=>document.getElementById(i),c=$('c'),d=$('d');let adresse='';
c.value=localStorage.getItem('code')||'';c.onchange=()=>{localStorage.setItem('code',c.value);appel('/etat')};
async function appel(u,m){if(c.value.length!=8)return;try{const r=await fetch(u,{method:m||'GET',headers:{'X-Code':c.value}});
if(!r.ok){$('v').textContent='Code refuse';c.value='';return}const e=await r.json();adresse=e.adresse;
$('v').textContent=e.actif?e.vitesse:'En pause';$('j').textContent=e.journal.join('\\n')}catch(x){$('v').textContent='PC injoignable'}}
async function solde(){if(!adresse){$('s').textContent='Demarrez une premiere fois.';return}
try{const x=await(await fetch('https://mempool.space/api/address/'+encodeURIComponent(adresse))).json(),t=x.chain_stats;
$('s').textContent=((t.funded_txo_sum-t.spent_txo_sum)/1e8).toFixed(8)+' BTC (confirme)'}catch(x){$('s').textContent='Solde indisponible'}}
setInterval(()=>appel('/etat'),2000);appel('/etat')</script>"""


class Telecommande(BaseHTTPRequestHandler):
    def repondre(self, statut, corps, genre="application/json"):
        self.send_response(statut)
        self.send_header("Content-Type", genre + "; charset=utf-8")
        self.end_headers()
        self.wfile.write(corps.encode())

    def autorise(self):
        if echecs[0] >= 10:
            return False
        if secrets.compare_digest(self.headers.get("X-Code", "").encode(), CODE_ACCES.encode()):
            return True
        echecs[0] += 1
        return False

    def do_GET(self):
        if self.path == "/":
            self.repondre(200, PAGE, "text/html")
        elif self.path == "/etat" and self.autorise():
            self.repondre(200, json.dumps(etat))
        else:
            self.repondre(403, "{}")

    def do_POST(self):
        if self.path in ("/demarrer", "/pause") and self.autorise():
            commandes.put(self.path[1:])
            self.repondre(200, json.dumps(etat))
        else:
            self.repondre(403, "{}")

    def log_message(self, *_):
        pass


def ip_locale():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def ouvrir_telecommande(port=8765):
    serveur = ThreadingHTTPServer(("0.0.0.0", port), Telecommande)
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    return f"http://{ip_locale()}:{serveur.server_port}"


def application():
    import tkinter as tk
    f = tk.Tk()
    f.title("CypherMine")
    f.configure(bg="black")
    style = {"bg": "black", "fg": "#35ff7a", "font": ("Courier", 12)}
    tk.Label(f, text="Votre adresse Bitcoin", **style).pack(pady=(16, 4))
    champ = tk.Entry(f, width=48, insertbackground="#35ff7a", **style)
    champ.pack(padx=16)
    vitesse = tk.Label(f, text="0.00 MH/s", bg="black", fg="#35ff7a", font=("Courier", 30, "bold"))
    vitesse.pack(pady=12)
    sortie = tk.Text(f, width=60, height=12, **style)
    fil = [None]

    def basculer():
        if fil[0] and fil[0].is_alive():
            arret.set()
            return
        adresse = champ.get().strip()
        if not adresse:
            print("Saisissez d'abord votre adresse.")
            return
        arret.clear()
        etat["adresse"] = adresse
        fil[0] = threading.Thread(target=miner, args=(adresse,), daemon=True)
        fil[0].start()

    bouton = tk.Button(f, text="DEMARRER", command=basculer, font=("Courier", 14, "bold"))
    bouton.pack()
    sortie.pack(padx=16, pady=16)

    def activer():
        try:
            url = ouvrir_telecommande()
        except OSError as e:
            print("Telecommande impossible :", e)
            return
        lien.config(state="disabled")
        print(f"Sur le telephone (meme Wi-Fi) : {url}")
        print("Code :", CODE_ACCES)

    lien = tk.Button(f, text="Activer la telecommande", command=activer)
    lien.pack(pady=6)

    def actualiser():
        while not commandes.empty():
            ordre = commandes.get()
            en_cours = bool(fil[0] and fil[0].is_alive())
            if (ordre == "demarrer" and not en_cours) or (ordre == "pause" and en_cours):
                basculer()
        while not journal.empty():
            m = journal.get().strip()
            if m.endswith("MH/s"):
                vitesse.config(text=m)
                etat["vitesse"] = m
            else:
                sortie.insert("end", "> " + m + "\n")
                sortie.see("end")
                if not m.startswith(("Code", "Sur le telephone")):
                    etat["journal"] = (etat["journal"] + [m])[-6:]
        actif = bool(fil[0] and fil[0].is_alive())
        etat["actif"] = actif
        bouton.config(text="ARRETER" if actif else "DEMARRER")
        f.after(200, actualiser)

    def fermer():
        arret.set()
        if fil[0]:
            fil[0].join(timeout=5)
        f.destroy()

    f.protocol("WM_DELETE_WINDOW", fermer)
    actualiser()
    f.mainloop()


if __name__ == "__main__":
    mp.freeze_support()
    application()
