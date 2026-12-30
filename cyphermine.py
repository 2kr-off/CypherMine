#!/usr/bin/env python3
"""CypherMine : application. Rien ne demarre sans un clic sur Demarrer."""
import base64
import ctypes
import shutil
import hashlib
import json
import multiprocessing as mp
import glob
import os
import platform
import subprocess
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
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOT = 100_000
DIFF1 = 0xFFFF << 208


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# --- Moteur rapide en C : compile au premier lancement si un compilateur existe ---
SOURCE_C = r"""
#include <stdint.h>
#include <string.h>
#define R(x,n) (((x)>>(n))|((x)<<(32-(n))))
static const uint32_t K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static const uint32_t H0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
static void tour(uint32_t *s,const uint32_t *m){
  uint32_t w[64],v[8];int i;
  for(i=0;i<16;i++)w[i]=m[i];
  for(;i<64;i++)w[i]=w[i-16]+(R(w[i-15],7)^R(w[i-15],18)^(w[i-15]>>3))+w[i-7]+(R(w[i-2],17)^R(w[i-2],19)^(w[i-2]>>10));
  memcpy(v,s,32);
#define T(a,b,c,d,e,f,g,h,j) { uint32_t t=h+(R(e,6)^R(e,11)^R(e,25))+(g^(e&(f^g)))+K[j]+w[j]; d+=t; h=t+(R(a,2)^R(a,13)^R(a,22))+((a&b)|(c&(a|b))); }
  {uint32_t a=v[0],b=v[1],c=v[2],d=v[3],e=v[4],f=v[5],g=v[6],h=v[7];
  for(i=0;i<64;i+=8){
    T(a,b,c,d,e,f,g,h,i) T(h,a,b,c,d,e,f,g,i+1) T(g,h,a,b,c,d,e,f,i+2) T(f,g,h,a,b,c,d,e,i+3)
    T(e,f,g,h,a,b,c,d,i+4) T(d,e,f,g,h,a,b,c,i+5) T(c,d,e,f,g,h,a,b,i+6) T(b,c,d,e,f,g,h,a,i+7)
  }
  s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;}
#undef T
}
static uint32_t lire(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
#ifdef _WIN32
__declspec(dllexport)
#endif
int chercher_c(const uint8_t *base,uint32_t debut,uint32_t n,const uint8_t *cible,uint32_t *trouves){
  uint32_t milieu[8],m[16],a[16]={0},b[16]={0},s[8],d[8],k,x;int i,nb=0;
  memcpy(milieu,H0,32);
  for(i=0;i<16;i++)m[i]=lire(base+4*i);
  tour(milieu,m);
  for(i=0;i<3;i++)a[i]=lire(base+64+4*i);
  a[4]=0x80000000;a[15]=640;b[8]=0x80000000;b[15]=256;
  for(k=0;k<n&&nb<5;k++){
    x=debut+k;
    a[3]=x<<24|(x&0xff00)<<8|(x>>8&0xff00)|x>>24;
    memcpy(s,milieu,32);tour(s,a);
    memcpy(b,s,32);memcpy(d,H0,32);tour(d,b);
    for(i=31;i>=0;i--){
      uint8_t o=(uint8_t)(d[i/4]>>(24-8*(i%4)));
      if(o!=cible[i]){if(o<cible[i])trouves[nb++]=x;break;}
    }
    if(i<0)trouves[nb++]=x;
  }
  return nb;
}
"""

MOTEUR = []  # rempli une fois par processus


def moteur():
    """Renvoie la fonction C, ou None : le calcul reste alors en Python."""
    if MOTEUR:
        return MOTEUR[0]
    fonction = None
    try:
        dossier = os.path.join(os.path.expanduser("~"), ".cyphermine_c")
        lib = os.path.join(dossier, "moteur_" + hashlib.sha256(SOURCE_C.encode()).hexdigest()[:12] + ".so")
        if not os.path.exists(lib):
            # sur Mac, lancer cc sans les outils Apple ouvrirait une fenetre d'installation
            if sys.platform == "darwin" and subprocess.run(["xcode-select", "-p"], capture_output=True).returncode:
                raise OSError("pas de compilateur")
            cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
            if not cc:
                raise OSError("pas de compilateur")
            os.makedirs(dossier, exist_ok=True)
            with open(lib + ".c", "w") as f:
                f.write(SOURCE_C)
            options = [cc, "-O3", "-shared", "-fPIC", lib + ".c", "-o", lib + ".tmp"]
            subprocess.run(options, check=True, capture_output=True, timeout=120)
            os.replace(lib + ".tmp", lib)
        f = ctypes.CDLL(lib).chercher_c
        f.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p,
                      ctypes.POINTER(ctypes.c_uint32)]
        # controle : le C doit retrouver le meme resultat que hashlib
        essai = bytes(range(76))
        cible = hashlib.sha256(hashlib.sha256(essai + struct.pack("<I", 1234567)).digest()).digest()
        sortie = (ctypes.c_uint32 * 5)()
        if f(essai, 1234567, 1, cible, sortie) == 1 and sortie[0] == 1234567:
            fonction = f
    except (OSError, AttributeError, subprocess.SubprocessError):
        pass
    MOTEUR.append(fonction)
    return fonction


def chercher(args):
    base, debut, cible = args
    f = moteur()
    if f:
        sortie = (ctypes.c_uint32 * 5)()
        nb = f(base, debut, max(0, min(LOT, 2**32 - debut)), min(cible, 2**256 - 1).to_bytes(32, "little"), sortie)
        return list(sortie[:nb])
    return chercher_python(args)


def chercher_python(args):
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
            reseau["difficulte"] = difficulte_reseau(self.travail[6])
            print("\nNouveau travail :", self.travail[0])
        elif methode == "mining.set_difficulty":
            self.difficulte = m["params"][0]
            print("\nDifficulté du pool :", self.difficulte)
        elif m.get("id") == 1:
            _, self.extranonce1, self.taille_en2 = m["result"]
        elif m.get("id") == 2:
            if not m.get("result"):
                sys.exit(f"Adresse refusée : {m.get('error')}")
        elif m.get("id") == 5 and etat.get("bloc"):
            noter_bloc({**etat["bloc"], "statut": "accepte" if m.get("result") else "refuse"})
        elif m.get("id") == 4:
            parts["acceptees" if m.get("result") else "refusees"] += 1
            print("\nPart acceptée !" if m.get("result") else f"\nPart refusée : {m.get('error')}")



journal = queue.Queue()
arret = threading.Event()
pause = threading.Event()
surchauffe = threading.Event()  # pilotee par la surveillance de temperature
MAX_COEURS = max(1, mp.cpu_count() - 1)
reglage = {"puissance": 50}  # pourcentage du maximum


def detecter():
    """Processeur et type d'ordinateur. La temperature n'est pas mesuree."""
    nom, portable = platform.processor(), None
    try:
        if sys.platform == "win32":
            import ctypes
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cle:
                nom = winreg.QueryValueEx(cle, "ProcessorNameString")[0]
            alim = (ctypes.c_ubyte * 12)()
            if ctypes.windll.kernel32.GetSystemPowerStatus(alim) and alim[1] != 255:
                portable = not alim[1] & 128  # 128 : aucune batterie
        elif sys.platform == "darwin":
            lire = lambda *c: subprocess.check_output(c, text=True, timeout=5).strip()
            nom = lire("sysctl", "-n", "machdep.cpu.brand_string")
            portable = "InternalBattery" in lire("pmset", "-g", "batt")
        else:
            with open("/proc/cpuinfo") as f:
                nom = next((l.split(":", 1)[1] for l in f if l.startswith("model name")), nom)
            portable = any(n.startswith("BAT") for n in os.listdir("/sys/class/power_supply"))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    # Dans le doute, on prend les limites d'un portable
    conseil, limite = (80, 100) if portable is False else (50, 70)
    genre = {True: "Ordinateur portable", False: "Ordinateur fixe", None: "Type inconnu"}[portable]
    return {"processeur": nom.strip() or "Processeur inconnu", "coeurs_pc": mp.cpu_count(),
            "genre": genre, "conseil": conseil, "limite": limite}
parts = {"acceptees": 0, "refusees": 0}
RECOMPENSE = 3.125  # BTC par bloc (jusqu'au prochain halving), hors frais
reseau = {"difficulte": 0}


def difficulte_reseau(nbits):
    n = int(nbits, 16)
    return DIFF1 / ((n & 0xFFFFFF) * 256 ** ((n >> 24) - 3))


def btc_theorique(mh_s, secondes):
    """Moyenne statistique attendue. Ce n'est pas un solde."""
    if not reseau["difficulte"]:
        return 0.0
    return mh_s * 1e6 * secondes / (reseau["difficulte"] * 2**32) * RECOMPENSE


def print(*textes, **_):
    journal.put(" ".join(str(t) for t in textes))


FICHIER_BLOC = os.path.join(os.path.expanduser("~"), ".cyphermine-bloc")


def noter_bloc(bloc):
    """Garde l'alerte meme si l'application est relancee."""
    etat["bloc"] = bloc
    try:
        with open(FICHIER_BLOC, "w") as f:
            json.dump(bloc, f)
    except OSError:
        pass


def lire_bloc():
    try:
        with open(FICHIER_BLOC) as f:
            bloc = json.load(f)
        return bloc if {"hash", "adresse", "statut"} <= set(bloc) else None
    except (OSError, ValueError, TypeError):
        return None


def miner(adresse):
    """Mine jusqu'a l'ordre d'arret : apres une coupure, se reconnecte tout seul."""
    while not arret.is_set():
        session(adresse)
        if not arret.is_set():
            print("Connexion perdue : nouvelle tentative dans 30 secondes.")
            arret.wait(30)


def session(adresse):
    pool = None
    try:
        pool = Pool("solo.ckpool.org" if not HOTE else HOTE, PORT, adresse)
        while not arret.is_set() and not (pool.travail and pool.extranonce1 is not None):
            pool.lire(1)
        rapide = moteur() is not None
        print("Moteur rapide (C) actif." if rapide else "Moteur Python (lent) : installez clang pour accelerer.")
        lot = LOT
        compteur = 0
        with mp.Pool(MAX_COEURS) as procs:
            while not arret.is_set():
                travail = pool.travail
                compteur += 1
                en2 = compteur.to_bytes(pool.taille_en2, "big").hex()
                base = construire_entete(travail, pool.extranonce1, en2)
                debut = 0
                while debut < 2**32 and not arret.is_set() and pool.travail is travail:
                    if pause.is_set() or surchauffe.is_set():
                        pool.lire(0.5)
                        continue
                    coeurs = MAX_COEURS
                    t0 = time.time()
                    cible = int(DIFF1 / pool.difficulte)
                    taches = [(base, debut + i * LOT, cible) for i in range(coeurs)]
                    for trouves in procs.map(chercher, taches):
                        for nonce in trouves:
                            empreinte = dsha256(base + struct.pack("<I", nonce))
                            ident = 4
                            n = int(travail[6], 16)  # cible du reseau
                            if int.from_bytes(empreinte, "little") <= (n & 0xFFFFFF) * 256 ** ((n >> 24) - 3):
                                ident = 5
                                noter_bloc({"hash": empreinte[::-1].hex(), "adresse": adresse, "statut": "envoye"})
                                print("BLOC TROUVE :", empreinte[::-1].hex())
                            pool.envoyer(ident, "mining.submit",
                                         [adresse, travail[0], en2, travail[7], f"{nonce:08x}"])
                    debut += LOT * coeurs
                    calcul = time.time() - t0
                    arret.wait(calcul * (100 / reglage["puissance"] - 1))  # repos selon la barre
                    print(f"\r{LOT * coeurs / max(time.time() - t0, 1e-6) / 1e6:.2f} MH/s")
                    pool.lire()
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
etat = {**detecter(), "temp": "Mesure de la temperature...", "bloc": None, "accepte": False, "estime": 0.0, "par_minute": 0.0, "actif": False, "pause": False, "puissance": 50,
        "duree": 0, "reste": 0, "acceptees": 0, "refusees": 0, "vitesse": "0.00 MH/s", "adresse": "", "journal": []}
commandes = queue.Queue()
FICHIER_CODE = os.path.join(os.path.expanduser("~"), ".cyphermine-code")


def code_acces():
    """Meme code d'un lancement a l'autre, pour que le telephone s'en souvienne."""
    try:
        with open(FICHIER_CODE, encoding="utf-8") as f:
            code = f.read().strip()
        if re.fullmatch(r"[0-9]{12}", code):
            return code
    except (OSError, ValueError):
        pass
    code = f"{secrets.randbelow(10**12):012d}"
    try:
        with open(FICHIER_CODE, "w", encoding="utf-8") as f:
            f.write(code)
    except OSError:
        pass
    return code


CODE_ACCES = code_acces()
etat["bloc"] = lire_bloc()
MAX_ECHECS = 10
echecs = [0]
verrou = threading.Lock()

ICONE = base64.b64decode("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")
MANIFESTE = json.dumps({"name": "CypherMine", "short_name": "CypherMine", "start_url": "/", "display": "standalone",
                        "background_color": "#050806", "theme_color": "#050806",
                        "icons": [{"src": "/icone.png", "sizes": "180x180", "type": "image/png"}]})

PAGE = """<!doctype html><html lang=fr><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=apple-mobile-web-app-capable content=yes>
<meta name=apple-mobile-web-app-title content=CypherMine><title>CypherMine Controleur</title>
<link rel=apple-touch-icon href=/icone.png><link rel=manifest href=/app.webmanifest><meta name=theme-color content="#050806">
<style>body{background:#050806;color:#f1f7f3;font:16px system-ui;padding:20px;max-width:460px;margin:auto;text-align:center}
input,button,a{box-sizing:border-box;display:block;width:100%;padding:14px;margin:8px 0;border-radius:12px;font-size:16px;text-align:center;text-decoration:none}
input{background:#0c120f;color:#fff;border:1px solid #1c2a22}button,a{background:#35ff7a;color:#02160a;border:0;font-weight:700}
#c{font-size:34px;letter-spacing:.35em;font-weight:700}[hidden]{display:none!important}
#b{padding:0;height:44px;accent-color:#35ff7a}#v{font-size:40px;color:#35ff7a}#n{font:700 22px monospace;color:#f7931a;margin:4px 0}.r{display:flex;gap:8px;align-items:center}.r>*{flex:1}pre{white-space:pre-wrap;color:#93a69b;overflow-wrap:anywhere;text-align:left}
svg:not(#g){width:150px;fill:none;stroke:#35ff7a;stroke-linejoin:round;filter:drop-shadow(0 0 12px #35ff7a)}
svg:not(#g) path{stroke-dasharray:1;animation:trace 1.6s both}svg circle{fill:#35ff7a;stroke:none;animation:point .4s 1.4s both}
@keyframes trace{from{stroke-dashoffset:1}}@keyframes point{from{opacity:0}}</style>
<svg viewBox="100 30 1054 1140" aria-hidden=true><path pathLength=1 stroke-width=60 d="M627 76 1095 342V842L625 1115 159 842V340Z"/>
<path pathLength=1 stroke-width=52 d="M810 295H487L314 426V565"/><path pathLength=1 stroke-width=52 d="M314 640V738L478 864H810"/>
<path pathLength=1 stroke-width=52 d="M952 415H532L435 494V671L530 750H952"/><circle cx=810 cy=300 r=48 /><circle cx=314 cy=566 r=48 /><circle cx=810 cy=861 r=48 /></svg>
<h1>CypherMine</h1>
<div id=porte><div style="font-size:84px" role=img aria-label="Cadenas verrouille">&#128274;</div><p>Collez ou tapez le code a 12 chiffres affiche sur le PC.</p>
<input id=c inputmode=numeric autocomplete=off maxlength=20 placeholder="---- ---- ----" aria-label="Code a 12 chiffres"><p id=m role=status></p></div>
<div id=panneau hidden><div id=bt role=alert hidden style="border:3px solid #f7931a;border-radius:14px;padding:12px;margin-bottom:12px">
<h2 style="color:#f7931a">Bloc trouve !</h2><p id=bs></p><a id=bl target=_blank rel=noopener>Verifier le bloc</a><a id=ba target=_blank rel=noopener>Verifier le paiement</a>
<p><small>La recompense n'est depensable qu'apres 100 confirmations (environ 17 heures). Ne payez jamais de frais pour la recevoir.</small></p><button onclick=vu()>J'ai verifie, masquer</button></div>
<div id=v>--</div>
<svg id=g viewBox="0 0 100 30" preserveAspectRatio=none style="width:100%;height:60px" aria-hidden=true><polyline id=l fill=none stroke="#35ff7a" vector-effect=non-scaling-stroke /></svg>
<div class=r><button id=b1 onclick="ordre('/demarrer')">Demarrer</button><button onclick="ordre('/pause')">Pause</button></div>
<div class=r><button onclick="ordre('/arreter')">Arreter</button><button onclick="ordre('/redemarrer')">Redemarrer</button></div>
<h3>Compteur BTC (estimation theorique)</h3><p id=n>0.00000000000000000000</p><p id=q></p>
<p><small>Moyenne statistique, pas un solde : rien n'est verse tant que ce PC ne trouve pas un bloc entier. Le vrai solde est plus bas.</small></p>
<h3>Puissance : <span id=p>--</span></h3>
<input type=range id=b min=10 max=100 step=10 aria-label="Puissance de minage" oninput="glisse=true;$('p').textContent=this.value+' %'" onchange="choisir(+this.value)">
<div id=z style="height:8px;border-radius:4px"></div><p id=k></p><p id=o></p>
<div id=al role=alertdialog aria-label="Alerte puissance" hidden style="border:2px solid #ff5b5b;border-radius:12px;padding:12px">
<h3 style="color:#ff5b5b">Alerte : limite depassee</h3><p>Vous etes prevenu : au-dela de la limite, l'ordinateur peut surchauffer, ralentir, faire beaucoup de bruit, s'eteindre ou s'user plus vite. La temperature n'est pas mesurable sur tous les appareils.</p>
<label style="display:flex;gap:10px;align-items:center;text-align:left"><input type=checkbox id=ok style="width:24px;height:24px;flex:none" onchange="$('su').disabled=!this.checked">Je comprends le risque et je valide mon choix.</label>
<button id=su disabled onclick=valide()>Suivant</button><button onclick=annule()>Annuler</button></div>
<h3>Arret automatique</h3><div class=r><button onclick="ordre('/min15')">15 min</button><button onclick="ordre('/min30')">30 min</button><button onclick="ordre('/min45')">45 min</button><button onclick="ordre('/min0')">Jamais</button></div>
<p id=r></p><h3>Temperature</h3><p id=te role=status>--</p><h3>Statistiques</h3><p id=t>--</p>
<h3>Versement sur mon compte</h3><p>Rien a transferer a la main : le compteur est une estimation, pas de l'argent. Si ce PC trouve un bloc, le pool verse la recompense directement a votre adresse :</p><p id=ad style="overflow-wrap:anywhere">--</p>
<h3>Solde de l'adresse</h3><p id=s>--</p><button onclick=solde()>Actualiser le solde</button>
<h3>Envoyer des bitcoins</h3><input id=d placeholder="Adresse du destinataire"><a href=# onclick="this.href='bitcoin:'+encodeURIComponent(d.value.trim())">Ouvrir mon portefeuille</a>
<pre id=j></pre></div><script>
const $=i=>document.getElementById(i),c=$('c'),d=$('d');let code='',adresse='',points=[],base=0,taux=0,recu=0,glisse=false,limite=100,accepte=false,voulu=0;
let bloc=null;
function vuDeja(){try{return localStorage.getItem('bloc-vu')}catch(x){return null}}
function alerte(b){const neuf=b&&b.hash!==(bloc&&bloc.hash);bloc=b;if(!b||vuDeja()===b.hash+b.statut){$('bt').hidden=true;return}
$('bt').hidden=false;$('bs').textContent={accepte:'Le pool a accepte le bloc.',refuse:'Le pool a refuse le bloc : aucun paiement attendu.',envoye:'Bloc envoye au pool, reponse en attente.'}[b.statut]||'';
$('bl').href='https://mempool.space/block/'+encodeURIComponent(b.hash);$('ba').href='https://mempool.space/address/'+encodeURIComponent(b.adresse);
if(neuf&&navigator.vibrate)navigator.vibrate([300,100,300])}
function vu(){try{localStorage.setItem('bloc-vu',bloc.hash+bloc.statut)}catch(x){}$('bt').hidden=true}
function choisir(v){if(v>limite&&!accepte){voulu=v;glisse=true;$('al').hidden=false;$('al').scrollIntoView({block:'center'})}else{$('al').hidden=true;glisse=false;ordre('/p'+v)}}
function annule(){$('al').hidden=true;$('ok').checked=false;$('su').disabled=true;glisse=false}
async function valide(){if(!$('ok').checked)return;const v=voulu;await ordre('/accepter');await new Promise(r=>setTimeout(r,400));await ordre('/p'+v);accepte=true;annule()}
setInterval(()=>{if(code)$('n').textContent=(base+taux*Math.min(2,(Date.now()-recu)/1000)).toFixed(20)+' BTC'},100);
function lire(){try{return localStorage.getItem('code')||''}catch(e){return ''}}
function garder(v){try{localStorage.setItem('code',v)}catch(e){}}
function sortir(texte){code='';garder('');c.value='';c.disabled=false;$('porte').hidden=false;$('panneau').hidden=true;$('m').textContent=texte}
function afficher(e){adresse=e.adresse;$('te').textContent=e.temp;alerte(e.bloc);$('ad').textContent=adresse;$('v').textContent=!e.actif?'Arrete':e.pause?'En pause':e.vitesse;
const c2=e.conseil,li=e.limite;limite=li;accepte=e.accepte;
$('z').style.width=100+'%';$('z').style.background='linear-gradient(90deg,#35ff7a '+((c2-10)/90*100)+'%,#f7931a 0 '+((li-10)/90*100)+'%,#ff5b5b 0)';
$('k').textContent='Conseil : '+c2+' %. Limite : '+li+' %.'+(e.puissance>c2?' Attention : surveillez la chaleur et le bruit.':'');
$('o').textContent=e.genre+' - '+e.processeur+' - '+e.coeurs_pc+' coeurs';
if(!glisse){$('b').value=e.puissance;$('p').textContent=e.puissance+' %'}
$('r').textContent=e.reste?'Arret dans '+Math.ceil(e.reste/60)+' min':'';
$('t').textContent='Duree '+Math.floor(e.duree/60)+' min '+e.duree%60+' s - parts acceptees '+e.acceptees+', refusees '+e.refusees;
base=e.estime;taux=e.par_minute/60;recu=Date.now();
$('q').textContent='Environ '+e.par_minute.toFixed(20)+' BTC par minute';
points=points.concat(e.actif&&!e.pause?parseFloat(e.vitesse):0).slice(-60);const haut=Math.max(...points,0.01);
$('l').setAttribute('points',points.map((y,i)=>i*100/59+','+(29-28*y/haut)).join(' '));$('j').textContent=e.journal.join('\\n')}
async function envoyer(url,methode,essai){const r=await fetch(url,{method:methode,headers:{'X-Code':essai}});
if(!r.ok){const e=await r.json().catch(()=>({}));sortir(e.bloque?'Bloque apres 10 codes faux. Relancez l application.':'Code refuse.');return null}return r.json()}
async function valider(essai){c.disabled=true;$('m').textContent='Verification...';
try{const e=await envoyer('/valider','POST',essai);if(!e)return;code=essai;garder(essai);$('porte').hidden=true;$('panneau').hidden=false;afficher(e)}
catch(x){c.disabled=false;c.value='';$('m').textContent='PC injoignable. Ouvrez CypherMine sur le PC.'}}
c.oninput=()=>{c.value=c.value.replace(/\\D/g,'').slice(0,12);if(c.value.length==12)valider(c.value)};
async function ordre(url){if(!code)return;try{const e=await envoyer(url,'POST',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}}
let enCours=false;
setInterval(async()=>{if(!code||enCours)return;enCours=true;try{const e=await envoyer('/etat','GET',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}enCours=false},1000);
async function solde(){if(!adresse){$('s').textContent='Demarrez une premiere fois.';return}
try{const x=await(await fetch('https://mempool.space/api/address/'+encodeURIComponent(adresse))).json(),t=x.chain_stats;
$('s').textContent=((t.funded_txo_sum-t.spent_txo_sum)/1e8).toFixed(8)+' BTC (confirme)'}catch(x){$('s').textContent='Solde indisponible'}}
</script>"""


# --- La chambre du mineur ---
PAGE += r"""
<style>
#salle{position:fixed;inset:0;z-index:20;background:#080a14;display:flex;flex-direction:column;align-items:center}
#salle[hidden]{display:none}
#salle>svg{width:100%;max-width:520px;height:auto;flex:1;min-height:0;filter:none;stroke:none;fill:#fff;font:700 13px system-ui;text-anchor:middle}
#salle>svg path{stroke-dasharray:none;animation:none}
#salle .o{cursor:pointer;outline:none}#salle .o:hover,#salle .o:focus-visible{filter:brightness(1.25)}
#menu{width:100%;max-width:460px;max-height:38%;overflow:auto;box-sizing:border-box;padding:12px 14px calc(12px + env(safe-area-inset-bottom));background:#111528;border-top:1px solid #ffffff1f;border-radius:20px 20px 0 0;display:grid;grid-template-columns:1fr 1fr;gap:8px;align-content:start;overflow-wrap:anywhere}
#menu h3,#menu p{grid-column:1/-1;margin:2px 0}#menu p{color:#aab3c5;font-size:14px}
#menu button{margin:0;padding:11px;font-size:15px;background:#1d2340;color:#fff;border:1px solid #ffffff24}
#menu button:first-of-type{background:#35ff7a;color:#02160a}
</style>
<button id=entrer hidden>Entrer dans la chambre</button>
<div id=salle hidden>
<svg viewBox="0 0 400 540" aria-label="Chambre du mineur"><defs><linearGradient id=mur x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#1b2140"/><stop offset=1 stop-color="#0f1328"/></linearGradient><linearGradient id=sol x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#4a3226"/><stop offset=1 stop-color="#1e140f"/></linearGradient><linearGradient id=bois x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#b9814f"/><stop offset=1 stop-color="#6e4527"/></linearGradient><linearGradient id=arm x1=0 y1=0 x2=1 y2=0><stop offset=0 stop-color="#7b4d2d"/><stop offset=1 stop-color="#4a2c19"/></linearGradient><linearGradient id=alu x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#c5ccda"/><stop offset=1 stop-color="#5d6578"/></linearGradient><linearGradient id=ecr x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#0a2a1b"/><stop offset=1 stop-color="#030d09"/></linearGradient><linearGradient id=drap x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#6573d6"/><stop offset=1 stop-color="#323d8c"/></linearGradient><linearGradient id=ciel x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color="#0a1a45"/><stop offset=1 stop-color="#3b2a66"/></linearGradient><radialGradient id=halo><stop offset=0 stop-color="#35ff7a" stop-opacity=".28"/><stop offset=1 stop-color="#35ff7a" stop-opacity="0"/></radialGradient><radialGradient id=chaud><stop offset=0 stop-color="#ffd79a" stop-opacity=".45"/><stop offset=1 stop-color="#ffd79a" stop-opacity="0"/></radialGradient></defs><rect x=0 y=0 width=400 height=400 rx=0 fill="url(#mur)" /><rect x=0 y=400 width=400 height=140 rx=0 fill="url(#sol)" /><rect x=0 y=394 width=400 height=9 rx=0 fill="#090b16" /><path d="M20 403L-88 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M65 403L-16 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M110 403L56 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M155 403L128 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M200 403L200 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M245 403L272 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M290 403L344 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M335 403L416 540" stroke="#000" stroke-opacity=".28" fill="none"/><path d="M380 403L488 540" stroke="#000" stroke-opacity=".28" fill="none"/><ellipse cx=200 cy=110 rx=190 ry=130 fill="url(#halo)"/><g transform="translate(14 30) scale(0.8 0.8) translate(-14 -30)"><rect x=14 y=30 width=62 height=104 rx=6 fill="#2a3152" /><rect x=19 y=35 width=52 height=94 rx=3 fill="url(#ciel)" /><path d="M45 35v94M19 82h52" stroke="#2a3152" stroke-width=4 /><ellipse cx=27 cy=46 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=62 cy=52 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=35 cy=68 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=55 cy=100 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=28 cy=112 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=64 cy=118 rx=1.3 ry=1.3 fill="#fff"/><ellipse cx=60 cy=66 rx=7 ry=7 fill="#f5edc9"/></g><g transform="translate(206 62) scale(0.84 0.84) translate(-206 -10)"><g class=o data-o=grand tabindex=0 role=button aria-label="Grand écran"><rect x=92 y=16 width=236 height=146 rx=12 fill="#000" fill-opacity=".45"/><rect x=88 y=10 width=236 height=146 rx=12 fill="url(#alu)" /><rect x=92 y=14 width=228 height=138 rx=9 fill="url(#ecr)" /><text x=206 y=33 fill="#8fb5a0" style="font-size:10px;letter-spacing:2px">BITCOIN MINÉS</text><text id=g-btc x=206 y=68 fill="#ffa62b" style="font-size:32px;font-weight:800">0 BTC</text><text id=g-est x=206 y=86 fill="#c8d6ce" style="font-size:10px">Estimation : --</text><path d="M110 97h192" stroke="#35ff7a" stroke-opacity=".3"/><text x=206 y=113 fill="#8fb5a0" style="font-size:10px;letter-spacing:2px">VITESSE DU MINAGE</text><text id=g-vit x=206 y=142 fill="#35ff7a" style="font-size:27px;font-weight:800">--</text><rect x=164.0 y=157 width=84 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=206 y=172 style="font-size:11px">Grand écran</text></g></g><g transform="translate(396 400) scale(1.34 1.2) translate(-396 -400)"><g class=o data-o=porte tabindex=0 role=button aria-label="Quitter le mineur"><rect x=328 y=172 width=66 height=228 rx=4 fill="#2b1a10" /><rect x=333 y=177 width=56 height=223 rx=2 fill="url(#arm)" /><rect x=340 y=188 width=42 height=82 rx=3 fill="none" stroke="#000" stroke-opacity=".35" stroke-width="3"/><rect x=340 y=292 width=42 height=92 rx=3 fill="none" stroke="#000" stroke-opacity=".35" stroke-width="3"/><ellipse cx=342 cy=282 rx=4.5 ry=4.5 fill="#ffd166"/><rect x=336 y=126 width=56 height=36 rx=8 fill="#a3242f" /><text x=364 y=141 style="font-size:10px">Quitter le</text><text x=364 y=154 style="font-size:10px">mineur</text></g></g><g transform="translate(2 400) scale(1.26 1.2) translate(-2 -400)"><g class=o data-o=armoire tabindex=0 role=button aria-label="Armoire : puissance"><ellipse cx=41 cy=401 rx=42 ry=7 fill="#000" opacity=".45"/><rect x=6 y=176 width=70 height=222 rx=5 fill="url(#arm)" /><rect x=2 y=170 width=78 height=10 rx=3 fill="#8d5c38" /><rect x=11 y=186 width=29 height=166 rx=2 fill="none" stroke="#000" stroke-opacity=".3" stroke-width="2"/><rect x=43 y=186 width=29 height=166 rx=2 fill="none" stroke="#000" stroke-opacity=".3" stroke-width="2"/><rect x=34 y=258 width=3 height=34 rx=1 fill="url(#alu)" /><rect x=46 y=258 width=3 height=34 rx=1 fill="url(#alu)" /><rect x=11 y=358 width=61 height=32 rx=2 fill="none" stroke="#000" stroke-opacity=".3" stroke-width="2"/><rect x=31 y=372 width=20 height=4 rx=2 fill="url(#alu)" /><rect x=11.0 y=204 width=60 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=41 y=219 style="font-size:11px">Armoire</text><rect x=8.0 y=225 width=66 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=41 y=240 style="font-size:11px">Puissance</text></g></g><g transform="translate(200 400) scale(0.76 0.76) translate(-200 -400)"><ellipse cx=200 cy=404 rx=125 ry=9 fill="#000" opacity=".4"/><rect x=98 y=322 width=9 height=80 rx=2 fill="#3d4356" /><rect x=294 y=322 width=9 height=80 rx=2 fill="#3d4356" /><rect x=86 y=308 width=230 height=15 rx=4 fill="url(#bois)" /><rect x=234 y=323 width=60 height=44 rx=3 fill="#7a4f2e" /><rect x=254 y=343 width=20 height=4 rx=2 fill="url(#alu)" /><g class=o data-o=pc tabindex=0 role=button aria-label="Écran du PC"><rect x=132 y=200 width=126 height=82 rx=7 fill="url(#alu)" /><rect x=136 y=204 width=118 height=72 rx=4 fill="url(#ecr)" /><text id=p-etat x=195 y=232 fill="#35ff7a" style="font-size:14px">CypherMine</text><rect x=156 y=256 width=7 height=6 rx=1 fill="#35ff7a" opacity=".7"/><rect x=167 y=251 width=7 height=11 rx=1 fill="#35ff7a" opacity=".7"/><rect x=178 y=254 width=7 height=8 rx=1 fill="#35ff7a" opacity=".7"/><rect x=189 y=247 width=7 height=15 rx=1 fill="#35ff7a" opacity=".7"/><rect x=200 y=250 width=7 height=12 rx=1 fill="#35ff7a" opacity=".7"/><rect x=211 y=244 width=7 height=18 rx=1 fill="#35ff7a" opacity=".7"/><rect x=222 y=248 width=7 height=14 rx=1 fill="#35ff7a" opacity=".7"/><rect x=188 y=282 width=14 height=20 rx=1 fill="url(#alu)" /><rect x=172 y=301 width=46 height=7 rx=3 fill="url(#alu)" /><rect x=151.0 y=179 width=88 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=195 y=194 style="font-size:13px">Écran du PC</text></g><ellipse cx=108 cy=262 rx=38 ry=44 fill="url(#chaud)"/><path d="M106 306V262l12-18" stroke="#c5ccda" stroke-width=3 fill="none"/><path d="M108 236l24 8-10 16z" fill="#ffd79a"/><rect x=94 y=304 width=24 height=5 rx=2 fill="#c5ccda" /><rect x=150 y=310 width=76 height=9 rx=3 fill="#151926" stroke="#35ff7a" stroke-opacity=".8"/><ellipse cx=240 cy=314 rx=8 ry=5 fill="#151926" stroke="#8b93a7"/><g class=o data-o=pc tabindex=0 role=button aria-label="PC"><rect x=270 y=234 width=40 height=74 rx=5 fill="#10131f" stroke="#8b93a7"/><ellipse cx=290 cy=258 rx=12 ry=12 fill="#05070d" stroke="#35ff7a" stroke-width="3"/><ellipse cx=290 cy=287 rx=12 ry=12 fill="#05070d" stroke="#35ff7a" stroke-width="3"/><rect x=273.0 y=211 width=34 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=290 y=226 style="font-size:13px">PC</text></g><rect x=134.0 y=327 width=108 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=188 y=342 style="font-size:13px">Clavier et souris</text><rect x=134.0 y=355 width=62 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=165 y=370 style="font-size:13px">Bureau</text></g><ellipse cx=290 cy=480 rx=86 ry=30 fill="#2c3566" opacity=".75"/><ellipse cx=290 cy=480 rx=66 ry=22 fill="none" stroke="#8d97d8" stroke-opacity=".5"/><g class=o data-o=lit tabindex=0 role=button aria-label="Lit : minuterie"><ellipse cx=118 cy=522 rx=118 ry=11 fill="#000" opacity=".45"/><rect x=8 y=424 width=20 height=98 rx=7 fill="url(#bois)" /><rect x=24 y=466 width=190 height=46 rx=9 fill="#eef1f8" /><rect x=34 y=448 width=56 height=28 rx=12 fill="#fff" /><path d="M84 462h120q16 0 16 16v36H84z" fill="url(#drap)"/><rect x=84 y=462 width=16 height=52 rx=2 fill="#aab3f0" /><rect x=22 y=510 width=200 height=11 rx=3 fill="url(#bois)" /><rect x=212 y=448 width=14 height=76 rx=5 fill="url(#bois)" /><rect x=104.0 y=477 width=96 height=21 rx=10.5 fill="#070a12" fill-opacity=".82" stroke="#ffffff" stroke-opacity=".18"/><text x=152 y=492 style="font-size:11px">Lit · Minuterie</text></g></svg>
<div id=menu></div></div>
<script>
(()=>{
const S=$('salle'),menu=$('menu');let e=null,ouvert='pc',avant=false,cle='';
const SITE_OFFICIEL='https://2kr-off.github.io/CypherMine/';
function el(t,texte,f){const x=document.createElement(t);x.textContent=texte;if(f)x.onclick=f;menu.append(x)}
function sortie(){S.hidden=true;$('entrer').hidden=false}
function dessiner(){if(!e)return;menu.textContent='';
if(ouvert==='pc'){el('h3','PC du mineur');el('button','Démarrer',()=>ordre('/demarrer'));el('button','Pause',()=>ordre('/pause'));el('button','Arrêter le minage',()=>ordre('/arreter'));el('button','Commandes classiques',sortie);el('button','Site officiel',()=>open(SITE_OFFICIEL,'_blank','noopener'))}
if(ouvert==='grand'){el('h3','Grand écran');el('p','Vitesse : '+e.vitesse);el('p','Parts acceptées : '+e.acceptees+', refusées : '+e.refusees);el('p','L’estimation n’est pas de l’argent : rien n’est versé sans un bloc entier.')}
if(ouvert==='armoire'){el('h3','Armoire : puissance '+e.puissance+' %');el('button','Moins vite',()=>ordre('/p'+Math.max(10,e.puissance-10)));el('button','Plus vite',()=>ordre('/p'+Math.min(e.accepte?100:e.limite,e.puissance+10)));el('p','Limite : '+e.limite+' %. '+e.temp)}
if(ouvert==='lit'){el('h3','Lit : minuterie');for(const [m,n] of [[15,'15 min'],[30,'30 min'],[45,'45 min'],[0,'Jamais']])el('button',n,()=>ordre('/min'+m));el('p',e.reste?'Arrêt dans '+Math.ceil(e.reste/60)+' min':'Pas d’arrêt automatique')}
if(ouvert==='porte'){el('h3','Quitter le mineur ?');el('button','Arrêter le minage et quitter',async()=>{await ordre('/arreter');sortie()});el('button','Quitter la chambre (le minage continue)',sortie)}}
for(const o of S.querySelectorAll('.o')){o.onclick=()=>{ouvert=o.dataset.o;dessiner()};o.onkeydown=k=>{if(k.key==='Enter')o.onclick()}}
$('entrer').onclick=()=>{S.hidden=false;$('entrer').hidden=true;dessiner()};
function maj(x){e=x;if(x.actif&&!avant)S.hidden=false;avant=x.actif;$('entrer').hidden=!S.hidden;
const tourne=x.actif&&!x.pause;
$('g-btc').textContent=x.bloc&&x.bloc.statut==='accepte'?'1 bloc trouvé':'0 BTC';
$('g-est').textContent='Estimation : '+x.estime.toFixed(12)+' BTC';
$('g-vit').textContent=tourne?x.vitesse:'À l’arrêt';
$('p-etat').textContent=tourne?'Minage…':x.pause?'En pause':'CypherMine';
const k=JSON.stringify([x.puissance,x.temp,x.vitesse,x.acceptees,x.refusees,x.accepte,Math.ceil(x.reste/60)]);if(k!==cle){cle=k;dessiner()}}
const base=afficher;afficher=x=>{base(x);maj(x)};
const fin=sortir;sortir=t=>{fin(t);S.hidden=true;$('entrer').hidden=true;avant=false};
})();
</script>
"""

# --- Cadenas sur le mineur floute, ouverture animee, mouvements fluides ---
PAGE += r"""
<style>
#salle{transition:filter 1s ease,transform 1s ease;animation:entree .5s ease both}
body.verrou #salle{filter:blur(9px) brightness(.55);transform:scale(1.04);pointer-events:none;user-select:none}
body.verrou #porte{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);z-index:40;width:min(90vw,360px);max-height:94vh;overflow:auto;box-sizing:border-box;padding:18px;border-radius:22px;background:#0b0f18d9;border:1px solid #ffffff26;box-shadow:0 20px 60px #000a}
#ouverture{position:fixed;inset:0;z-index:50;display:grid;place-items:center;pointer-events:none;animation:partir .45s ease 1.15s forwards}
#ouverture>svg{width:150px;height:170px;fill:none;stroke:#35ff7a;stroke-width:9;stroke-linecap:round;overflow:visible;filter:drop-shadow(0 0 18px #35ff7a);animation:bond 1.2s cubic-bezier(.2,.9,.3,1) both}
#ouverture>svg path{stroke-dasharray:none;animation:none}
#ouverture .anse{transform-origin:90px 75px;animation:ouvrir .7s cubic-bezier(.3,1.5,.5,1) .3s forwards}
body #c{font-size:24px;letter-spacing:.12em}
@keyframes ouvrir{40%{transform:translateY(-22px)}100%{transform:translateY(-22px) rotate(38deg)}}
@keyframes bond{0%{transform:scale(.6);opacity:0}30%{transform:scale(1.08);opacity:1}100%{transform:scale(1)}}
@keyframes partir{to{opacity:0;transform:scale(1.35)}}
@keyframes entree{from{opacity:0}}
button,a{transition:transform .2s ease,filter .2s ease,background-color .3s ease}
button:active,a:active{transform:scale(.96)}
#salle .o{transition:filter .3s ease}
@media (prefers-reduced-motion:reduce){#salle,#ouverture,#ouverture *{animation:none!important;transition:none!important}#ouverture{display:none}}
</style>
<script>
(()=>{
const S=$('salle'),P=$('porte');
function verrouiller(){document.body.classList.add('verrou');S.hidden=false;S.inert=true;$('entrer').hidden=true}
new MutationObserver(()=>{
if(!P.hidden||!document.body.classList.contains('verrou'))return;
document.body.classList.remove('verrou');S.inert=false;S.hidden=false;$('entrer').hidden=true;
const o=document.createElement('div');o.id='ouverture';
o.innerHTML='<svg viewBox="0 0 120 140"><path class="anse" d="M30 70V45a30 30 0 0 1 60 0v25"/><rect x="18" y="68" width="84" height="66" rx="14" fill="#06150d"/><path d="M60 92v18"/></svg>';
document.body.append(o);setTimeout(()=>o.remove(),1700);
if(navigator.vibrate)navigator.vibrate(60)}).observe(P,{attributes:true,attributeFilter:['hidden']});
const fermer=sortir;sortir=t=>{fermer(t);verrouiller()};
S.addEventListener('click',k=>{if(k.target.closest('.o'))$('menu').animate([{opacity:0,transform:'translateY(14px)'},{opacity:1,transform:'none'}],{duration:280,easing:'ease-out'})});
verrouiller();
})();
</script>
"""

ORDRES = ("valider", "demarrer", "pause", "arreter", "redemarrer", "accepter", *(f"p{v}" for v in range(10, 101, 10)),
          "min0", "min15", "min30", "min45")


TEMP_MAX = 85
TEMP_REPRISE = 65
REPOS_MIN = 120  # secondes de repos au minimum
SANS_MESURE = "Temperature non mesurable sur cet ordinateur : surveillez-la vous-meme."


def lire_temperature():
    """Renvoie (degres ou None, processeur bride par la chaleur)."""
    try:
        if sys.platform == "darwin":  # macOS ne donne pas les degres sans droits administrateur
            sortie = subprocess.check_output(["pmset", "-g", "therm"], text=True, timeout=10)
            limite = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", sortie)
            return None, bool(limite) and int(limite[1]) < 100
        if sys.platform == "win32":
            commande = ("(Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation"
                        " | Measure-Object HighPrecisionTemperature -Maximum).Maximum")
            sortie = subprocess.check_output(["powershell", "-NoProfile", "-Command", commande], text=True,
                                             timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
            mesures = [float(sortie.strip().replace(",", ".")) / 10 - 273.15]
        else:
            mesures = []
            for zone in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
                with open(zone) as f:
                    mesures.append(int(f.read()) / 1000)
        mesures = [v for v in mesures if 1 < v < 130]
        return (max(mesures) if mesures else None), False
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, False


def surveiller():
    """Releve toutes les 10 s : arrete le calcul si c'est chaud, le relance une fois refroidi."""
    depuis, par_bride = 0, False
    while True:
        valeur, bride = lire_temperature()
        chaud = bride or (valeur is not None and valeur >= TEMP_MAX)
        if chaud:
            if not surchauffe.is_set():
                surchauffe.set()
                depuis, par_bride = time.time(), bride
                journal.put("Arret automatique : temperature trop elevee.")
        elif surchauffe.is_set() and time.time() - depuis >= REPOS_MIN:
            refroidi = valeur <= TEMP_REPRISE if valeur is not None else par_bride
            if refroidi:
                surchauffe.clear()
                journal.put("Temperature redescendue : reprise possible.")
        if surchauffe.is_set():
            texte = "Arret pour refroidir. Relance automatique apres refroidissement"
            texte += "." if valeur is None else f" : {valeur:.0f} C, objectif {TEMP_REPRISE} C."
        elif valeur is not None:
            texte = f"Temperature : {valeur:.0f} C (arret a {TEMP_MAX} C, relance a {TEMP_REPRISE} C)"
        else:
            texte = SANS_MESURE
        etat["temp"] = texte
        time.sleep(10)


class Telecommande(BaseHTTPRequestHandler):
    def repondre(self, statut, corps, genre="application/json"):
        self.send_response(statut)
        self.send_header("Content-Type", genre + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(corps if isinstance(corps, bytes) else corps.encode())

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
        elif self.path == "/icone.png":
            self.repondre(200, ICONE, "image/png")
        elif self.path == "/app.webmanifest":
            self.repondre(200, MANIFESTE, "application/manifest+json")
        elif self.path == "/etat" and self.autorise():
            self.repondre(200, json.dumps(etat))
        else:
            self.refuser()

    def do_POST(self):
        if self.path[1:] in ORDRES and self.autorise():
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


class Serveur(ThreadingHTTPServer):
    # Sous Windows, cette option laisserait deux applications partager le meme port :
    # le telephone parlerait a l'ancienne, qui refuse le nouveau code.
    allow_reuse_address = os.name != "nt"


def ouvrir_telecommande(port=8765):
    for essai in range(port, port + 10):
        try:
            serveur = Serveur(("0.0.0.0", essai), Telecommande)
            break
        except OSError:
            if essai == port + 9:
                raise
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    return f"http://{ip_locale()}:{serveur.server_port}"


# --- QR code (version 3, correction L, 53 caracteres au plus), sans module externe ---
def qr_matrice(texte):
    octets = texte.encode()
    if len(octets) > 53:
        raise ValueError("adresse trop longue pour le QR code")
    bits = "0100" + f"{len(octets):08b}" + "".join(f"{o:08b}" for o in octets) + "0000"
    donnees = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    donnees += [(236, 17)[i % 2] for i in range(55 - len(donnees))]

    def produit(a, b):  # multiplication dans GF(256)
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = (a << 1) ^ (0x11D if a & 128 else 0)
            b >>= 1
        return r

    generateur, racine = [1], 1
    for _ in range(15):
        generateur = [x ^ produit(y, racine) for x, y in zip(generateur + [0], [0] + generateur)]
        racine = produit(racine, 2)
    reste = [0] * 15
    for o in donnees:
        f = o ^ reste.pop(0)
        reste.append(0)
        reste = [r ^ produit(g, f) for r, g in zip(reste, generateur[1:])]
    flux = "".join(f"{o:08b}" for o in donnees + reste)

    n = 29
    grille = [[None] * n for _ in range(n)]

    def poser(x, y, noir):
        if 0 <= x < n and 0 <= y < n:
            grille[y][x] = bool(noir)

    for i in range(n):
        poser(6, i, i % 2 == 0)
        poser(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                poser(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    for dy in range(-2, 3):
        for dx in range(-2, 3):
            poser(22 + dx, 22 + dy, max(abs(dx), abs(dy)) != 1)
    fmt = 0b111011111000100  # correction L, masque 0
    b = [(fmt >> i) & 1 for i in range(15)]
    for i in range(6):
        poser(8, i, b[i])
    poser(8, 7, b[6])
    poser(8, 8, b[7])
    poser(7, 8, b[8])
    for i in range(9, 15):
        poser(14 - i, 8, b[i])
    for i in range(8):
        poser(n - 1 - i, 8, b[i])
    for i in range(8, 15):
        poser(8, n - 15 + i, b[i])
    poser(8, n - 8, 1)

    k, montee = 0, True
    for droite in range(n - 1, 0, -2):
        if droite <= 6:
            droite -= 1
        for y in (range(n - 1, -1, -1) if montee else range(n)):
            for x in (droite, droite - 1):
                if grille[y][x] is None:
                    bit = k < len(flux) and flux[k] == "1"
                    grille[y][x] = bit ^ ((x + y) % 2 == 0)
                    k += 1
        montee = not montee
    return grille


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

    def copier():
        f.clipboard_clear()
        f.clipboard_append(CODE_ACCES)
        etiquette.config(text="Code copie ! Collez-le dans le controleur")
        f.after(2000, lambda: etiquette.config(text=texte_code))

    texte_code = "\U0001F512 Code : " + " ".join(CODE_ACCES[i:i + 4] for i in range(0, 12, 4)) + " (cliquer pour copier)"
    etiquette = tk.Label(f, text=texte_code, cursor="hand2", **style)
    etiquette.pack(pady=(0, 8))
    etiquette.bind("<Button-1>", lambda _: copier())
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

    suivi = {"relancer": False, "fin": 0, "duree": 0.0, "instant": time.time()}

    def lancer():
        fermer_ecran()
        if en_minage():
            return
        arret.clear()
        pause.clear()
        suivi["duree"] = 0.0
        etat.update(estime=0.0, par_minute=0.0)
        parts.update(acceptees=0, refusees=0)
        fil[0] = threading.Thread(target=miner, args=(etat["adresse"],), daemon=True)
        fil[0].start()

    def afficher_code():
        ecran["phase"] = "code"
        c = ecran["toile"]
        c.delete("all")
        x, y = c.winfo_width() / 2, c.winfo_height() / 2
        c.create_text(x, y - 270, text="Tapez ce code sur le controleur", fill="white", font=("Courier", 16, "bold"))
        groupes = " ".join(CODE_ACCES[i:i + 4] for i in range(0, 12, 4))
        numero = c.create_text(x, y - 218, text=groupes, fill=VERT, font=("Courier", 30, "bold"))
        info = c.create_text(x, y - 184, text="Cliquez sur le code pour le copier", fill="white", font=("Courier", 12))

        def copier_ici(_):
            copier()
            c.itemconfig(info, text="Code copie !")

        c.tag_bind(numero, "<Button-1>", copier_ici)
        c.tag_bind(numero, "<Enter>", lambda _: c.config(cursor="hand2"))
        c.tag_bind(numero, "<Leave>", lambda _: c.config(cursor=""))
        c.create_text(x, y - 150, text="Meme Wi-Fi : scannez le QR code ou ouvrez le lien", fill="white",
                      font=("Courier", 12))
        lien = c.create_text(x, y - 120, text=ecran["url"], fill=VERT, font=("Courier", 16, "underline"))
        c.tag_bind(lien, "<Button-1>", lambda _: webbrowser.open(ecran["url"]))
        c.tag_bind(lien, "<Enter>", lambda _: c.config(cursor="hand2"))
        c.tag_bind(lien, "<Leave>", lambda _: c.config(cursor=""))
        module = 7
        matrice = qr_matrice(ecran["url"])
        cote = (len(matrice) + 8) * module  # marge blanche de 4 modules
        gauche, haut = x - cote / 2, y - 95
        c.create_rectangle(gauche, haut, gauche + cote, haut + cote, fill="white", outline="white")
        for j, ligne in enumerate(matrice):
            for i, noir in enumerate(ligne):
                if noir:
                    px, py = gauche + (i + 4) * module, haut + (j + 4) * module
                    c.create_rectangle(px, py, px + module, py + module, fill="black", outline="black")
        annuler = tk.Button(c, text="Annuler", command=fermer_ecran, font=("Courier", 12, "bold"))
        c.create_window(x, haut + cote + 25, window=annuler)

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
        if en_minage():
            pause.clear()  # reprise apres une pause
            return
        if ecran["phase"]:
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

    def arreter():
        fermer_ecran()
        suivi.update(relancer=False, fin=0)
        arret.set()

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
                if en_minage():
                    pause.set()
            elif ordre == "arreter":
                arreter()
            elif ordre == "redemarrer":
                if en_minage():
                    arret.set()
                    suivi["relancer"] = True
                else:
                    demarrer()
            elif ordre.startswith("p") and ordre[1:].isdigit():
                reglage["puissance"] = min(int(ordre[1:]), 100 if etat["accepte"] else etat["limite"])
            elif ordre == "accepter":
                etat["accepte"] = True  # valable jusqu'a la fermeture de l'application
            elif ordre.startswith("min"):
                minutes = int(ordre[3:])
                suivi["fin"] = time.time() + minutes * 60 if minutes else 0
        maintenant = time.time()
        if en_minage() and not (pause.is_set() or surchauffe.is_set()):
            ecoule = maintenant - suivi["instant"]
            suivi["duree"] += ecoule
            mh_s = float(etat["vitesse"].split()[0])
            etat["estime"] += btc_theorique(mh_s, ecoule)
            etat["par_minute"] = btc_theorique(mh_s, 60)
        else:
            etat["par_minute"] = 0.0
        suivi["instant"] = maintenant
        if suivi["fin"] and maintenant >= suivi["fin"]:
            arreter()
            print("Arret automatique.")
        if suivi["relancer"] and not en_minage():
            suivi["relancer"] = False
            lancer()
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
        etat.update(pause=pause.is_set() or surchauffe.is_set(), puissance=reglage["puissance"], duree=int(suivi["duree"]),
                    reste=max(0, int(suivi["fin"] - time.time())) if suivi["fin"] else 0, **parts)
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
    threading.Thread(target=surveiller, daemon=True).start()
    actualiser()
    f.mainloop()


if __name__ == "__main__":
    mp.freeze_support()
    application()
