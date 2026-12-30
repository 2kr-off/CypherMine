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
        if re.fullmatch(r"[0-9]{6}", code):
            return code
    except (OSError, ValueError):
        pass
    code = f"{secrets.randbelow(10**6):06d}"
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
<div id=porte><p>Tapez le code a 6 chiffres affiche sur le PC.</p>
<input id=c inputmode=numeric autocomplete=off maxlength=6 placeholder="------" aria-label="Code a 6 chiffres"><p id=m role=status></p></div>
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
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&lire())valider(lire())});
c.oninput=()=>{c.value=c.value.replace(/\\D/g,'');if(c.value.length==6)valider(c.value)};
async function ordre(url){if(!code)return;try{const e=await envoyer(url,'POST',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}}
let enCours=false;
setInterval(async()=>{if(!code||enCours)return;enCours=true;try{const e=await envoyer('/etat','GET',code);if(e)afficher(e)}catch(x){$('v').textContent='PC injoignable'}enCours=false},1000);
async function solde(){if(!adresse){$('s').textContent='Demarrez une premiere fois.';return}
try{const x=await(await fetch('https://mempool.space/api/address/'+encodeURIComponent(adresse))).json(),t=x.chain_stats;
$('s').textContent=((t.funded_txo_sum-t.spent_txo_sum)/1e8).toFixed(8)+' BTC (confirme)'}catch(x){$('s').textContent='Solde indisponible'}}
if(lire())valider(lire())</script>"""


# --- Salle des machines en 3D ---
PAGE += r"""
<style>
#salle{position:fixed;inset:0;z-index:20;background:#05060d;overflow:hidden;perspective:900px;text-align:center;--n:#7c5cff}
#salle[hidden]{display:none}
#monde,#monde *{transform-style:preserve-3d;box-sizing:border-box}
#cam{position:absolute;left:50%;top:48%;width:0;height:0;transform-style:preserve-3d}
#monde{position:absolute;transition:transform 1s cubic-bezier(.6,0,.2,1)}
.mur{position:absolute;background:#121427;border:3px solid var(--n)}
.fan{position:absolute;width:110px;height:110px;border-radius:50%;border:6px solid var(--n);box-shadow:0 0 30px var(--n);background:#080914}
.fan::after{content:"";position:absolute;inset:6px;border-radius:50%;background:repeating-conic-gradient(var(--n) 0 25deg,transparent 0 72deg);animation:helice var(--v,2s) linear infinite;animation-play-state:var(--jeu,paused)}
@keyframes helice{to{transform:rotate(360deg)}}
#tele{position:absolute;left:-340px;top:-460px;width:680px;height:440px;background:#000;border:12px solid #222639;box-shadow:0 0 70px var(--n);transform:translateZ(-495px);color:#fff;padding:12px;font:30px/1.3 system-ui;overflow:hidden}
#tele b{display:block;font-size:84px;line-height:1.1;color:#35ff7a}
#tele svg{display:block;width:100%;height:80px;margin:12px 0;fill:none;stroke:#35ff7a;stroke-width:5}
.meuble,.meuble *{position:absolute;cursor:pointer}
.pivot{transition:transform 1s .5s}
.ouvert .gauche{transform:rotateY(-115deg)}.ouvert .droite{transform:rotateY(115deg)}.ouvert .couvercle{transform:rotateX(105deg)}
.nom[hidden]{display:none}
.nom{width:200px;margin-left:-100px;padding:4px;border-radius:20px;background:#000c;border:2px solid var(--n);color:#fff;font:700 26px system-ui}
.barre{position:absolute;top:12px;z-index:2;width:auto!important;padding:10px 16px!important;background:#000c!important;color:#fff!important;border:1px solid var(--n)!important}
#menu{position:absolute;left:8px;right:8px;bottom:8px;z-index:2;max-width:440px;max-height:45%;overflow:auto;margin:auto;background:#0b0d1cee;border:2px solid var(--n);border-radius:16px;padding:12px;overflow-wrap:anywhere}
#eclair{position:absolute;inset:0;background:#cfe8ff;opacity:0;pointer-events:none;z-index:1}
#eclair.go{animation:flash .5s}
@keyframes flash{20%{opacity:.8}}
@media (prefers-reduced-motion:reduce){#monde,.meuble button{transition:none}.fan::after,#eclair.go{animation:none}}
</style>
<button id=entrer hidden>Entrer dans la salle des machines</button>
<div id=salle hidden><div id=cam><div id=monde></div></div>
<button class=barre id=retour style="left:12px" aria-label="Revenir face a la tele" hidden>&#8592;</button>
<button class=barre id=sortie style="right:12px">Commandes classiques</button>
<div id=menu hidden></div><div id=eclair></div></div>
<script>
(()=>{
const M=$('monde'),S=$('salle'),menu=$('menu');let e=null,ouvert=null,avant=false,parts=null;
function el(parent,cls,css,tag){const x=document.createElement(tag||'div');x.className=cls;x.style.cssText=css;parent.append(x);return x}
function mur(w,h,t){return el(M,'mur','width:'+w+'px;height:'+h+'px;left:'+(-w/2)+'px;top:'+(-h/2)+'px;transform:'+t)}
const haut='translateY(-380px) ';
const fond=mur(720,1400,haut+'translateZ(-500px)'),g=mur(1100,1400,haut+'translateX(-360px) translateZ(50px) rotateY(90deg)'),dr=mur(1100,1400,haut+'translateX(360px) translateZ(50px) rotateY(-90deg)');
mur(720,1100,'translateY(320px) translateZ(50px) rotateX(90deg)').style.background='repeating-linear-gradient(90deg,#2b2030 0 78px,#17121d 78px 82px)';
for(const [m,x] of [[g,1030],[dr,70]])el(m,'fan','left:'+(x-55)+'px;top:700px');
const tele=el(M,'','');tele.id='tele';
const BOIS='repeating-linear-gradient(90deg,#8a5630 0 11px,#9a6438 11px 19px,#744522 19px 25px)',CHENE='repeating-linear-gradient(90deg,#b98a55 0 14px,#c99a63 14px 23px,#a87945 23px 30px)',ACIER='linear-gradient(105deg,#8f99a6,#eef2f6 45%,#9aa4b1)',NOIR='#171922',OR='linear-gradient(90deg,#a97b1f,#ffe08a,#a97b1f)';
function groupe(p,x,y,z,c){return el(p,c||'','transform:translate3d('+x+'px,'+y+'px,'+z+'px)')}
function boite(p,x,y,z,w,h,d,c){const b=groupe(p,x,y,z);
for(const [W,H,t,o] of [[w,h,'translateZ('+d/2+'px)',0],[w,h,'rotateY(180deg) translateZ('+d/2+'px)',.45],[d,h,'rotateY(90deg) translateZ('+w/2+'px)',.3],[d,h,'rotateY(-90deg) translateZ('+w/2+'px)',.18],[w,d,'rotateX(90deg) translateZ('+h/2+'px)',-.15],[w,d,'rotateX(-90deg) translateZ('+h/2+'px)',.55]]){
const k=o<0?'rgba(255,255,255,'+-o+')':'rgba(0,0,0,'+o+')';
el(b,'','width:'+W+'px;height:'+H+'px;left:'+-W/2+'px;top:'+-H/2+'px;transform:'+t+';background:linear-gradient('+k+','+k+'),'+c)}return b}
function caisson(m,w,h,d,pied,c,fond){const y=-pied-h/2;boite(m,0,y,-d/2+4,w,h,8,fond||c);for(const x of [-w/2+5,w/2-5])boite(m,x,y,0,10,h,d,c);boite(m,0,-pied-h+5,0,w,10,d,c);boite(m,0,-pied-5,0,w,10,d,c)}
function porte(m,x,y,z,w,h,sens,c,poignee){const v=el(groupe(m,x,y,z),'pivot '+(sens>0?'gauche':'droite'),'');boite(v,sens*w/2,0,0,w,h,9,c);boite(v,sens*w/2,0,6,w-24,h-30,3,c);boite(v,sens*(w-13),0,13,7,46,9,poignee)}
const SITE_OFFICIEL='https://2kr-off.github.io/CypherMine/'; // adresse complete du site officiel, commencant par https://
function ventilo(p,x,y,z,t){el(groupe(p,x,y,z),'fan','width:'+t+'px;height:'+t+'px;left:'+-t/2+'px;top:'+-t/2+'px;border-width:4px')}
function texte(p,x,y,z,w,h,css){return el(p,'','width:'+w+'px;height:'+h+'px;left:'+-w/2+'px;top:'+-h/2+'px;transform:translate3d('+x+'px,'+y+'px,'+z+'px);text-align:center;font:700 16px system-ui;color:#fff;'+css)}
const FABRIQUE={
armoire(m){for(const x of [-100,100])for(const z of [-45,45])boite(m,x,-180,z,10,360,10,ACIER);
for(let r=0;r<4;r++){const y=-58-r*86;boite(m,0,y+36,0,210,8,104,NOIR);boite(m,0,y,0,180,62,88,ACIER);for(const x of [-52,8]){boite(m,x,y,46,56,56,4,NOIR);ventilo(m,x,y,50,50)}for(let i=0;i<3;i++)boite(m,62,y-16+i*16,46,22,6,3,i?'#35ff7a':'#f7931a')}},
frigo(m){boite(m,0,-12,0,160,24,100,NOIR);boite(m,0,-125,0,140,200,80,ACIER);for(const y of [-175,-75]){boite(m,0,y,41,100,94,3,NOIR);ventilo(m,0,y,45,88)}
for(const x of [-52,52]){boite(m,x,-260,0,16,70,16,'#22d3ff');boite(m,x/2,-296,0,68,16,16,'#22d3ff')}boite(m,0,-250,0,40,50,40,'rgba(34,211,255,.6)')},
etagere(m){boite(m,0,-165,0,170,330,80,NOIR);for(let r=0;r<9;r++){const y=-30-r*34;boite(m,0,y,42,150,28,5,'#2b303d');for(let i=0;i<5;i++)boite(m,-58+i*13,y,46,6,6,3,(i+r)%3?'#35ff7a':'#22d3ff');boite(m,44,y,46,46,5,3,'#596070')}},
bureau(m){boite(m,0,-118,0,280,14,130,CHENE);for(const x of [-128,128])for(const z of [-52,52])boite(m,x,-55,z,13,112,13,NOIR);
boite(m,-20,-129,-30,70,8,44,NOIR);boite(m,-20,-150,-38,16,40,12,NOIR);boite(m,-20,-232,-38,212,132,10,NOIR);
const e=texte(m,-20,-232,-31,196,116,'padding:14px 6px;background:#04130a;border:2px solid #35ff7a');
el(e,'','position:static;font-size:24px;color:#35ff7a').textContent='CYPHERMINE';el(e,'','position:static;margin-top:8px').textContent='Site officiel';
el(e,'','position:static;font-size:13px;overflow-wrap:anywhere').textContent=SITE_OFFICIEL.replace('https://','');
boite(m,-30,-130,30,120,7,40,'repeating-linear-gradient(90deg,#222 0 8px,#35ff7a 8px 10px)');boite(m,56,-133,34,18,12,28,NOIR);
boite(m,114,-165,-18,42,82,80,NOIR);boite(m,114,-165,24,6,62,2,'#35ff7a');ventilo(m,114,-180,27,30)},
coffre(m){boite(m,0,-62,0,140,116,100,'linear-gradient(120deg,#3a414d,#646d7c,#353b46)');for(const x of [-55,55])boite(m,x,-4,0,22,8,90,NOIR);
texte(m,0,-62,52,86,86,'border-radius:50%;background:#f7931a;font-size:58px;line-height:82px;border:3px solid #ffe08a').textContent='₿'}};
const MEUBLES={
frigo:['Froid',-305,-464,0,160,310,100,.6],
etagere:['Serveur',-154,-468,0,170,330,80,.65],
bureau:['Poste CypherMine',0,-450,0,280,300,140,.7],
coffre:['Coffre BTC',151,-458,0,140,125,100,.75],
armoire:['Mineurs',298,-468,0,230,360,110,.5]};
for(const [id,[nom,x,z,r,w,h,,t]] of Object.entries(MEUBLES)){
const m=el(M,'meuble','transform:translate3d('+x+'px,320px,'+z+'px) rotateY('+r+'deg) scale3d('+t+','+t+','+t+')');FABRIQUE[id](m);
el(m,'nom','transform:translate3d(0,'+(-h-45)+'px,20px) rotateY('+-r+'deg)').textContent=nom;if(id==='bureau')m.lastChild.hidden=true;
m.setAttribute('role','button');m.setAttribute('aria-label',nom);m.tabIndex=0;m.onclick=()=>aller(id,x,320-h*t/2,z,r);m.onkeydown=k=>{if(k.key==='Enter')m.click()};MEUBLES[id].push(m)}
function camera(t){M.style.transform=t}
function aller(id,x,y,z,r){retour();ouvert=id;MEUBLES[id][8].classList.add('ouvert');camera('translateZ(420px) translateY(-60px) rotateY('+(-r)+'deg) translate3d('+(-x)+'px,'+(-y)+'px,'+(-z)+'px)');$('retour').hidden=false;dessiner()}
function retour(){if(ouvert)MEUBLES[ouvert][8].classList.remove('ouvert');ouvert=null;menu.hidden=true;$('retour').hidden=true;camera('none')}
function ligne(t){el(menu,'','margin:6px 0').textContent=t}
function bouton(t,f){const b=el(menu,'','','button');b.textContent=t;b.onclick=f}
function puissance(d){let v=Math.max(10,Math.min(100,e.puissance+d));if(v>e.limite&&!e.accepte){v=e.limite;dessiner('Limite atteinte. Pour la depasser, validez l alerte dans les commandes classiques.');}ordre('/p'+v)}
let note='',histo=[];
function dessiner(n){if(n)note=n;if(!ouvert||!e)return;menu.hidden=false;menu.textContent='';
if(ouvert==='armoire'){ligne('Puissance : '+e.puissance+' % (conseil '+e.conseil+' %)');bouton('Moins vite',()=>puissance(-10));bouton('Plus vite',()=>puissance(10));if(note)ligne(note)}
if(ouvert==='bureau'){bouton('Demarrer',()=>ordre('/demarrer'));bouton('Pause',()=>ordre('/pause'));bouton('Arreter',()=>ordre('/arreter'));if(SITE_OFFICIEL)bouton('Ouvrir le site officiel',()=>open(SITE_OFFICIEL,'_blank','noopener'));else ligne('Site officiel : lien a ajouter')}
if(ouvert==='frigo'){ligne('Temperature : '+e.temp)}
if(ouvert==='etagere'){ligne('Vitesse : '+e.vitesse);ligne('Parts acceptees '+e.acceptees+', refusees '+e.refusees);ligne('Duree : '+Math.floor(e.duree/60)+' min');e.journal.slice(-3).forEach(ligne)}
if(ouvert==='coffre'){ligne('Adresse de versement : '+(e.adresse||'--'));ligne(e.bloc?'Un bloc a ete envoye au pool : verifiez dans les commandes classiques.':'Coffre vide : aucun bloc trouve.')}}
$('retour').onclick=()=>{note='';retour()};
$('sortie').onclick=()=>{S.hidden=true;$('entrer').hidden=false};
$('entrer').onclick=()=>{S.hidden=false;taille();retour()};
function taille(){$('cam').style.transform='scale('+Math.min(innerWidth/505,innerHeight/760)+')'}
addEventListener('resize',taille);
function maj(x){const avantMenu=e&&JSON.stringify([e.puissance,e.temp,e.vitesse,e.acceptees,e.refusees,e.journal,e.bloc]);e=x;$('entrer').hidden=!S.hidden;
if(x.actif&&!avant){S.hidden=false;$('entrer').hidden=true;taille()}avant=x.actif;
const tourne=x.actif&&!x.pause;S.style.setProperty('--jeu',tourne?'running':'paused');S.style.setProperty('--v',(1.8-x.puissance/62)+'s');
const t=parseFloat((String(x.temp).match(/\d+([.,]\d+)?/)||[0])[0]);S.style.setProperty('--n',t>=75?'#ff4d4d':t>=60?'#ff9f1a':'#7c5cff');
tele.textContent='';ligneTele('MINAGE DE BITCOIN');el(tele,'','','b').textContent=x.bloc&&x.bloc.statut==='accepte'?'1 bloc':'0 BTC';ligneTele('réellement minés');
histo=histo.concat(tourne?parseFloat(x.vitesse)||0:0).slice(-60);const haut2=Math.max(...histo,.01);
const G='http://www.w3.org/2000/svg',svg=document.createElementNS(G,'svg'),l=document.createElementNS(G,'polyline');svg.setAttribute('viewBox','0 0 590 170');l.setAttribute('points',histo.map((v,i)=>i*590/Math.max(histo.length-1,1)+','+(165-v/haut2*155)).join(' '));svg.append(l);tele.append(svg);
ligneTele((tourne?x.vitesse:'À l’arrêt')+' · '+x.puissance+' %');ligneTele('Parts acceptées : '+x.acceptees);ligneTele('Estimation : '+x.estime.toFixed(12)+' BTC');
if(parts!==null&&x.acceptees>parts){const f=$('eclair');f.classList.remove('go');void f.offsetWidth;f.classList.add('go')}parts=x.acceptees;
if(avantMenu!==JSON.stringify([x.puissance,x.temp,x.vitesse,x.acceptees,x.refusees,x.journal,x.bloc]))dessiner()}
function ligneTele(t){el(tele,'','').textContent=t}
const base=afficher;afficher=x=>{base(x);maj(x)};
const fin=sortir;sortir=t=>{fin(t);S.hidden=true;$('entrer').hidden=true;avant=false};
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
        for i, chiffre in enumerate(CODE_ACCES):
            gauche = x - 186 + i * 63
            c.create_rectangle(gauche, y - 245, gauche + 54, y - 180, outline=VERT, width=2)
            c.create_text(gauche + 27, y - 212, text=chiffre, fill=VERT, font=("Courier", 30, "bold"))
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
