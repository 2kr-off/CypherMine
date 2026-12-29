#!/usr/bin/env python3
"""CypherMine : application. Rien ne demarre sans un clic sur Demarrer."""
import hashlib
import json
import multiprocessing as mp
import os
import random
import re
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



# --- Sauvegarde de l'adresse (adresse publique uniquement) ---
FICHIER = os.path.join(os.path.expanduser("~"), ".cyphermine.json")
FORMAT_ADRESSE = re.compile(r"(bc1[a-z0-9]{11,87}|BC1[A-Z0-9]{11,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})")


def lire_adresse():
    try:
        with open(FICHIER, encoding="utf-8") as f:
            adresse = json.load(f).get("adresse", "")
        return adresse if FORMAT_ADRESSE.fullmatch(adresse) else ""
    except (OSError, ValueError, AttributeError, TypeError):
        return ""


def sauver_adresse(adresse):
    try:
        with open(FICHIER, "w", encoding="utf-8") as f:
            json.dump({"adresse": adresse}, f)
        return True
    except OSError:
        return False


# --- Telecommande (reseau local, ouverte au clic sur Demarrer) ---
etat = {"actif": False, "vitesse": "0.00 MH/s", "adresse": "", "journal": []}
commandes = queue.Queue()
CODE_ACCES = f"{secrets.randbelow(10**6):06d}"
MAX_ECHECS = 10
echecs = [0]
verrou = threading.Lock()

PAGE = """<!doctype html><html lang=fr><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=apple-mobile-web-app-capable content=yes>
<meta name=apple-mobile-web-app-title content=CypherMine><title>CypherMine Controleur</title>
<style>body{background:#050806;color:#f1f7f3;font:16px system-ui;padding:20px;max-width:460px;margin:auto;text-align:center}
input,button,a{box-sizing:border-box;display:block;width:100%;padding:14px;margin:8px 0;border-radius:12px;font-size:16px;text-align:center;text-decoration:none}
input{background:#0c120f;color:#fff;border:1px solid #1c2a22}button,a{background:#35ff7a;color:#02160a;border:0;font-weight:700}
#c{font-size:34px;letter-spacing:.35em;font-weight:700}[hidden]{display:none!important}
#v{font-size:40px;color:#35ff7a}pre{white-space:pre-wrap;color:#93a69b;overflow-wrap:anywhere;text-align:left}
svg{width:150px;fill:none;stroke:#35ff7a;stroke-linejoin:round;filter:drop-shadow(0 0 12px #35ff7a)}
svg path{stroke-dasharray:1;animation:trace 1.6s both}svg circle{fill:#35ff7a;stroke:none;animation:point .4s 1.4s both}
@keyframes trace{from{stroke-dashoffset:1}}@keyframes point{from{opacity:0}}</style>
<svg viewBox="100 30 1054 1140" aria-hidden=true><path pathLength=1 stroke-width=60 d="M627 76 1095 342V842L625 1115 159 842V340Z"/>
<path pathLength=1 stroke-width=52 d="M810 295H487L314 426V565"/><path pathLength=1 stroke-width=52 d="M314 640V738L478 864H810"/>
<path pathLength=1 stroke-width=52 d="M952 415H532L435 494V671L530 750H952"/><circle cx=810 cy=300 r=48 /><circle cx=314 cy=566 r=48 /><circle cx=810 cy=861 r=48 /></svg>
<h1>CypherMine</h1>
<div id=porte><p>Tapez le code a 6 chiffres affiche sur le PC.</p>
<input id=c inputmode=numeric autocomplete=off maxlength=6 placeholder="------" aria-label="Code a 6 chiffres"><p id=m role=status></p></div>
<div id=panneau hidden><div id=v>--</div><button onclick="ordre('/demarrer')">Demarrer</button><button onclick="ordre('/pause')">Pause</button>
<h3>Solde de l'adresse</h3><p id=s>--</p><button onclick=solde()>Actualiser le solde</button>
<h3>Envoyer des bitcoins</h3><input id=d placeholder="Adresse du destinataire"><a href=# onclick="this.href='bitcoin:'+encodeURIComponent(d.value.trim())">Ouvrir mon portefeuille</a>
<pre id=j></pre></div><script>
const $=i=>document.getElementById(i),c=$('c'),d=$('d');let code='',adresse='';
function lire(){try{return sessionStorage.getItem('code')||''}catch(e){return ''}}
function garder(v){try{sessionStorage.setItem('code',v)}catch(e){}}
function sortir(texte){code='';garder('');c.value='';c.disabled=false;$('porte').hidden=false;$('panneau').hidden=true;$('m').textContent=texte}
function afficher(e){adresse=e.adresse;$('v').textContent=e.actif?e.vitesse:'En pause';$('j').textContent=e.journal.join('\\n')}
async function envoyer(url,methode,essai){const r=await fetch(url,{method:methode,headers:{'X-Code':essai}});
if(!r.ok){const e=await r.json().catch(()=>({}));sortir(e.bloque?'Bloque apres 10 codes faux. Relancez l application.':'Code refuse.');return null}return r.json()}
async function valider(essai){c.disabled=true;$('m').textContent='Verification...';
try{const e=await envoyer('/valider','POST',essai);if(!e)return;code=essai;garder(essai);$('porte').hidden=true;$('panneau').hidden=false;afficher(e)}
catch(x){sortir('PC injoignable.')}}
c.oninput=()=>{c.value=c.value.replace(/\\D/g,'');if(c.value.length==6)valider(c.value)};
async function ordre(url){if(!code)return;try{const e=await envoyer(url,'POST',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}}
let enCours=false;
setInterval(async()=>{if(!code||enCours)return;enCours=true;try{const e=await envoyer('/etat','GET',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}enCours=false},1000);
async function solde(){if(!adresse){$('s').textContent='Demarrez une premiere fois.';return}
try{const x=await(await fetch('https://mempool.space/api/address/'+encodeURIComponent(adresse))).json(),t=x.chain_stats;
$('s').textContent=((t.funded_txo_sum-t.spent_txo_sum)/1e8).toFixed(8)+' BTC (confirme)'}catch(x){$('s').textContent='Solde indisponible'}}
if(lire())valider(lire())</script>"""


class Telecommande(BaseHTTPRequestHandler):
    def repondre(self, statut, corps, genre="application/json"):
        self.send_response(statut)
        self.send_header("Content-Type", genre + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(corps.encode())

    def autorise(self):
        with verrou:
            if echecs[0] >= MAX_ECHECS:
                return False
            if secrets.compare_digest(self.headers.get("X-Code", "").encode(), CODE_ACCES.encode()):
                return True
            echecs[0] += 1
            return False

    def refuser(self):
        self.repondre(403, json.dumps({"bloque": echecs[0] >= MAX_ECHECS}))

    def do_GET(self):
        if self.path == "/":
            self.repondre(200, PAGE, "text/html")
        elif self.path == "/etat" and self.autorise():
            self.repondre(200, json.dumps(etat))
        else:
            self.refuser()

    def do_POST(self):
        if self.path in ("/valider", "/demarrer", "/pause") and self.autorise():
            commandes.put(self.path[1:])
            self.repondre(200, json.dumps(etat))
        else:
            self.refuser()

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


# --- Animation du logo (coordonnees sur une grille de 1254) ---
TRACES = [
    (60, [(627, 76), (1095, 342), (1095, 842), (625, 1115), (159, 842), (159, 340), (627, 76)]),
    (52, [(810, 295), (487, 295), (314, 426), (314, 565)]),
    (52, [(314, 640), (314, 738), (478, 864), (810, 864)]),
    (52, [(952, 415), (532, 415), (435, 494), (435, 671), (530, 750), (952, 750)]),
]
POINTS = [(810, 300), (314, 566), (810, 861)]
VERT = "#35ff7a"
DUREE = 4.2


def portion(points, part):
    """Debut d'une ligne brisee, jusqu'a la fraction demandee de sa longueur."""
    longueurs = [((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5 for (x1, y1), (x2, y2) in zip(points, points[1:])]
    reste = sum(longueurs) * min(1, max(0, part))
    sortie = [points[0]]
    for (x1, y1), (x2, y2), lg in zip(points, points[1:], longueurs):
        if reste <= 0:
            break
        k = min(1, reste / lg)
        sortie.append((x1 + (x2 - x1) * k, y1 + (y2 - y1) * k))
        reste -= lg
    return sortie


def dessiner(c, t, largeur, hauteur, pluie):
    """Une image de l'animation a l'instant t (en secondes)."""
    c.delete("all")
    for goutte in pluie:
        x, y0, vitesse_chute = goutte
        y = (y0 + vitesse_chute * t) % (hauteur + 120) - 60
        for i in range(5):
            c.create_text(x * largeur, y - i * 16, text=random.choice("01₿"),
                          fill=("#1fae55", "#178a43", "#106a33", "#0a4a24", "#063016")[i],
                          font=("Courier", 12, "bold"))
    # Le logo se dessine, pulse, puis disparait en s'ouvrant
    sortie = max(0, (t - 3.3) / (DUREE - 3.3))
    pulse = 1 + 0.04 * ((t * 3) % 1) if 1.8 < t < 3.3 else 1
    taille = min(largeur, hauteur) * 0.55 * pulse * (1 - sortie)
    cx, cy = largeur / 2, hauteur * 0.42

    def ecran(x, y):
        return cx + (x - 627) / 1254 * taille, cy + (y - 595) / 1254 * taille

    for i in range(3):
        rayon = ((t * 0.7 + i / 3) % 1) * max(largeur, hauteur) * 0.7
        if t > 1.5:
            c.create_oval(cx - rayon, cy - rayon, cx + rayon, cy + rayon, outline="#0d3d20", width=2)
    if taille > 8:
        for i, (epaisseur, points) in enumerate(TRACES):
            ligne = portion(points, (t - i * 0.3) / 1.1)
            if len(ligne) < 2:
                continue
            coords = [v for p in ligne for v in ecran(*p)]
            for couleur, grossi in (("#0f5c2e", 2.2), (VERT, 1)):
                c.create_line(*coords, fill=couleur, width=max(1, epaisseur / 1254 * taille * grossi),
                              capstyle="round", joinstyle="miter")
        if t > 1.7:
            r = 48 / 1254 * taille
            for point in POINTS:
                x, y = ecran(*point)
                c.create_oval(x - r, y - r, x + r, y + r, fill=VERT, outline=VERT)
    if 1.4 < t < 3.6:
        nom = "CypherMine"
        trouves = int((t - 1.4) / 0.12)
        texte = "".join(l if i < trouves else random.choice("0123456789ABCDEF#$%&") for i, l in enumerate(nom))
        c.create_text(cx, hauteur * 0.82, text=texte, fill="white", font=("Courier", 28, "bold"))


def application():
    import tkinter as tk
    f = tk.Tk()
    f.title("CypherMine")
    f.configure(bg="black")
    f.minsize(640, 600)
    style = {"bg": "black", "fg": VERT, "font": ("Courier", 12)}
    tk.Label(f, text="Votre adresse Bitcoin (sauvegardee sur ce PC)", **style).pack(pady=(16, 4))
    champ = tk.Entry(f, width=48, insertbackground=VERT, **style)
    champ.pack(padx=16)
    champ.insert(0, lire_adresse())
    vitesse = tk.Label(f, text="0.00 MH/s", bg="black", fg=VERT, font=("Courier", 30, "bold"))
    vitesse.pack(pady=12)
    sortie = tk.Text(f, width=60, height=12, **style)
    fil = [None]
    # phase : "" (repos), "animation" ou "code"
    ecran = {"phase": "", "appaire": False, "url": "", "tache": None, "toile": None}

    def en_minage():
        return bool(fil[0] and fil[0].is_alive())

    def fermer_ecran():
        if ecran["tache"]:
            f.after_cancel(ecran["tache"])
            ecran["tache"] = None
        if ecran["toile"]:
            ecran["toile"].destroy()
            ecran["toile"] = None
        ecran["phase"] = ""

    def lancer():
        fermer_ecran()
        if en_minage():
            return
        arret.clear()
        fil[0] = threading.Thread(target=miner, args=(etat["adresse"],), daemon=True)
        fil[0].start()

    def afficher_code():
        ecran["phase"] = "code"
        c = ecran["toile"]
        c.delete("all")
        x, y = c.winfo_width() / 2, c.winfo_height() / 2
        c.create_text(x, y - 150, text="Tapez ce code sur le controleur", fill="white", font=("Courier", 16, "bold"))
        for i, chiffre in enumerate(CODE_ACCES):
            gauche = x - 243 + i * 82
            c.create_rectangle(gauche, y - 100, gauche + 70, y, outline=VERT, width=2)
            c.create_text(gauche + 35, y - 50, text=chiffre, fill=VERT, font=("Courier", 40, "bold"))
        c.create_text(x, y + 45, text="Sur le telephone (meme Wi-Fi), ouvrez :", fill="white", font=("Courier", 13))
        c.create_text(x, y + 80, text=ecran["url"], fill=VERT, font=("Courier", 18, "bold"))
        annuler = tk.Button(c, text="Annuler", command=fermer_ecran, font=("Courier", 12, "bold"))
        c.create_window(x, y + 150, window=annuler)

    def animer():
        fermer_ecran()
        ecran["phase"] = "animation"
        c = ecran["toile"] = tk.Canvas(f, bg="black", highlightthickness=0)
        c.place(x=0, y=0, relwidth=1, relheight=1)
        pluie = [(random.random(), random.uniform(0, 900), random.uniform(90, 300)) for _ in range(28)]
        debut = time.time()

        def image():
            t = time.time() - debut
            if t < DUREE:
                dessiner(c, t, c.winfo_width(), c.winfo_height(), pluie)
                ecran["tache"] = f.after(33, image)
                return
            ecran["tache"] = None
            if ecran["appaire"]:
                lancer()
            else:
                afficher_code()

        image()

    def demarrer():
        if en_minage() or ecran["phase"]:
            return
        adresse = champ.get().strip()
        if not FORMAT_ADRESSE.fullmatch(adresse):
            print("Adresse non valide. Saisissez une adresse Bitcoin (bc1..., 1... ou 3...), jamais votre phrase secrete.")
            return
        if echecs[0] >= MAX_ECHECS and not ecran["appaire"]:
            print("Telecommande bloquee apres 10 codes faux : relancez l'application.")
            return
        if not ecran["url"]:
            try:
                ecran["url"] = ouvrir_telecommande()
            except OSError as e:
                print("Telecommande impossible :", e)
                return
        etat["adresse"] = adresse
        if not sauver_adresse(adresse):
            print("Adresse non sauvegardee (ecriture impossible).")
        animer()

    def basculer():
        if en_minage():
            arret.set()
        else:
            demarrer()

    bouton = tk.Button(f, text="DEMARRER", command=basculer, font=("Courier", 14, "bold"))
    bouton.pack()
    sortie.pack(padx=16, pady=16)

    def actualiser():
        while not commandes.empty():
            ordre = commandes.get()
            if ordre == "valider":
                ecran["appaire"] = True
                if ecran["phase"]:
                    lancer()
            elif ordre == "demarrer":
                demarrer()
            elif ordre == "pause":
                fermer_ecran()
                arret.set()
        if ecran["phase"] == "code" and echecs[0] >= MAX_ECHECS:
            fermer_ecran()
            print("Telecommande bloquee apres 10 codes faux : relancez l'application.")
        while not journal.empty():
            m = journal.get().strip()
            if m.endswith("MH/s"):
                vitesse.config(text=m)
                etat["vitesse"] = m
            else:
                sortie.insert("end", "> " + m + "\n")
                sortie.see("end")
                etat["journal"] = (etat["journal"] + [m])[-6:]
        etat["actif"] = en_minage()
        bouton.config(text="ARRETER" if etat["actif"] else "DEMARRER")
        f.after(100, actualiser)

    def fermer():
        adresse = champ.get().strip()
        if FORMAT_ADRESSE.fullmatch(adresse):
            sauver_adresse(adresse)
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
