#!/usr/bin/env python3
"""CypherMine pour Android (Termux). Rien ne demarre sans un appui sur Demarrer.
Lancement : python mineur_android.py
"""
import base64
import ctypes
import shutil
import hashlib
import json
import multiprocessing as mp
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
import string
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
        self.envoyer(3, "mining.suggest_difficulty", [1])  # difficulte adaptee a un telephone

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
MAX_COEURS = 1  # un seul processus sur telephone
reglage = {"puissance": 30}  # pourcentage du maximum


def detecter():
    return {"processeur": platform.machine() or "Processeur inconnu", "coeurs_pc": mp.cpu_count(),
            "genre": "Telephone Android", "conseil": 30, "limite": 50}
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


class Simple:
    """Calcule dans le processus principal : Android gere mal multiprocessing."""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def map(self, fonction, taches):
        return [fonction(t) for t in taches]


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
        with Simple() as procs:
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
                                print("BTC TROUVE :", empreinte[::-1].hex())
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
etat = {**detecter(), "temp": "Mesure de la temperature...", "bloc": None, "accepte": False, "temps": "--", "estime": 0.0, "par_minute": 0.0, "actif": False, "pause": False, "puissance": 50,
        "duree": 0, "reste": 0, "acceptees": 0, "refusees": 0, "vitesse": "0.00 MH/s", "adresse": "", "journal": []}
commandes = queue.Queue()
SYMBOLES = "!@$*-_=+?"


def code_acces():
    """16 caracteres tires au hasard a chaque lancement : minuscules, majuscules, chiffres, symboles."""
    groupes = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLES)
    while True:
        code = "".join(secrets.choice("".join(groupes)) for _ in range(16))
        if all(any(x in groupe for x in code) for groupe in groupes):
            return code


def temps_pour_1_btc(par_minute):
    """Duree moyenne theorique pour 1 BTC."""
    if not par_minute:
        return "--"
    ans = 1 / par_minute / 525960
    for seuil, unite in ((1e9, "milliards d'années"), (1e6, "millions d'années")):
        if ans >= seuil:
            return f"environ {ans / seuil:.1f} {unite}"
    return f"environ {ans:.0f} ans" if ans >= 1 else f"environ {ans * 365.25:.1f} jours"


CODE_ACCES = code_acces()
etat["bloc"] = lire_bloc()
MAX_ECHECS = 10
echecs = [0]
verrou = threading.Lock()

ICONE = base64.b64decode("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")
MANIFESTE = json.dumps({"name": "CypherMine", "short_name": "CypherMine", "start_url": "/", "display": "standalone",
                        "background_color": "#050806", "theme_color": "#050806",
                        "icons": [{"src": "/icone.png", "sizes": "180x180", "type": "image/png"}]})

PAGE = r"""<!doctype html><html lang=fr><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=apple-mobile-web-app-capable content=yes><title>CypherMine</title>
<link rel=apple-touch-icon href=/icone.png><link rel=manifest href=/app.webmanifest>
<style>body{background:#000;color:#fff;font:16px system-ui;max-width:420px;margin:auto;padding:20px;text-align:center}
input,button,a{box-sizing:border-box;display:block;width:100%;padding:14px;margin:8px 0;border-radius:10px;font-size:16px}
input{background:#111;color:#fff;border:1px solid #333;text-align:center}button,a{background:#35ff7a;color:#000;border:0;font-weight:700;text-decoration:none}
[hidden]{display:none!important}input[type=range]{padding:0}.g{font:700 22px monospace;color:#35ff7a;overflow-wrap:anywhere}small{color:#999}</style>
<h1>CypherMine</h1>
<div id=porte><p>Scannez le QR code, ou tapez le code à 16 caractères.</p>
<input id=c maxlength=16 autocomplete=off autocapitalize=off autocorrect=off spellcheck=false aria-label="Code à 16 caractères"><p id=m role=status></p></div>
<div id=panneau hidden>
<div id=bt role=alert hidden style="border:2px solid #f7931a;border-radius:10px;padding:12px"><h2>BTC trouvé !</h2><p id=bs></p>
<a id=bl target=_blank rel=noopener>Vérifier le BTC</a><a id=ba target=_blank rel=noopener>Vérifier le paiement</a><button onclick=vu()>Masquer</button></div>
<p id=v class=g>--</p>
<button onclick="ordre('/demarrer')">Démarrer</button><button onclick="ordre('/pause')">Pause</button><button onclick="ordre('/arreter')">Arrêter</button>
<p>Puissance : <span id=p>--</span></p><input type=range id=b min=10 max=100 step=10 aria-label=Puissance oninput="glisse=true;$('p').textContent=this.value+' %'" onchange="choisir(+this.value)">
<h3>BTC miné</h3><p class=g id=reel>0 BTC</p><p><small>Estimation statistique (pas de l'argent) :</small><br><span id=n>--</span></p>
<h3>Temps pour 1 BTC</h3><p class=g id=t>--</p><p><small>Moyenne théorique. En réalité un BTC trouvé rapporte 3,125 d'un coup, ou rien.</small></p>
<p><small id=te></small><br><small id=r></small></p></div>
<script>
const $=i=>document.getElementById(i),c=$('c');let code='',bloc=null,limite=100,accepte=false,occupe=false,glisse=false;
function lire(k){try{return localStorage.getItem(k)||''}catch(x){return ''}}
function garder(k,v){try{localStorage.setItem(k,v)}catch(x){}}
function sortir(texte){code='';garder('code','');c.value='';$('porte').hidden=false;$('panneau').hidden=true;$('m').textContent=texte}
function alerte(b){bloc=b;$('reel').textContent=b&&b.statut==='accepte'?'3,125 BTC (à confirmer)':'0 BTC';
$('bt').hidden=!b||lire('vu')===b.hash+b.statut;if(!b)return;
$('bs').textContent={accepte:'Le pool a accepté.',refuse:'Le pool a refusé : aucun paiement.',envoye:'Envoyé au pool, réponse en attente.'}[b.statut]||'';
$('bl').href='https://mempool.space/block/'+encodeURIComponent(b.hash);$('ba').href='https://mempool.space/address/'+encodeURIComponent(b.adresse)}
function vu(){garder('vu',bloc.hash+bloc.statut);$('bt').hidden=true}
function afficher(e){limite=e.limite;accepte=e.accepte;alerte(e.bloc);$('v').textContent=!e.actif?'Arrêté':e.pause?'En pause':e.vitesse;
if(!glisse){$('b').value=e.puissance;$('p').textContent=e.puissance+' %'}$('n').textContent=e.estime.toFixed(20)+' BTC';$('t').textContent=e.temps;
$('te').textContent=e.temp;$('r').textContent=e.reste?'Arrêt automatique dans '+Math.ceil(e.reste/60)+' min':''}
async function envoyer(url,methode,essai){const r=await fetch(url,{method:methode,headers:{'X-Code':essai}});
if(!r.ok){const e=await r.json().catch(()=>({}));sortir(e.bloque?'Bloqué après 10 codes faux. Relancez l’application.':'Code refusé.');return null}return r.json()}
async function valider(essai){$('m').textContent='Vérification...';
try{const e=await envoyer('/valider','POST',essai);if(!e)return;code=essai;garder('code',essai);$('porte').hidden=true;$('panneau').hidden=false;afficher(e)}
catch(x){$('m').textContent='Code non valide ou mineur injoignable.'}}
async function ordre(url){if(!code)return;try{const e=await envoyer(url,'POST',code);if(e)afficher(e)}catch(x){$('v').textContent='Mineur injoignable'}}
async function choisir(v){if(v>limite&&!accepte){if(!confirm('Au-delà de '+limite+' %, l’appareil peut surchauffer et s’user. Continuer ?')){$('b').value=limite;v=limite}else await ordre('/accepter')}
await new Promise(r=>setTimeout(r,300));await ordre('/p'+v);setTimeout(()=>{glisse=false},500)}
c.oninput=()=>{if(c.value.length===16)valider(c.value)};
setInterval(async()=>{if(!code||occupe)return;occupe=true;try{const e=await envoyer('/etat','GET',code);if(e)afficher(e)}catch(x){$('v').textContent='Mineur injoignable'}occupe=false},1000);
const depart=location.hash.slice(1)||lire('code');if(location.hash)history.replaceState(null,'','/');if(depart.length===16)valider(depart);
</script>"""

ORDRES = ("valider", "demarrer", "pause", "arreter", "redemarrer", "accepter", *(f"p{v}" for v in range(10, 101, 10)),
          "min0", "min15", "min30", "min45")


TEMP_MAX = 42  # temperature de la batterie
TEMP_REPRISE = 36
REPOS_MIN = 120  # secondes de repos au minimum
SANS_MESURE = "Temperature non mesuree : installez Termux:API (voir le guide), et surveillez le telephone."


def lire_temperature():
    """Temperature de la batterie, donnee par Termux:API."""
    try:
        sortie = subprocess.check_output(["termux-battery-status"], text=True, timeout=10)
        return float(json.loads(sortie)["temperature"]), False
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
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


DUREE_AUTO = 0  # minutes : 0 = pas d'arret automatique


def application():
    adresse = lire_adresse()
    saisie = input(f"Votre adresse Bitcoin [{adresse}] : ").strip() or adresse
    if not FORMAT_ADRESSE.fullmatch(saisie):
        sys.stdout.write("Adresse non valide. Jamais de phrase secrete ici.\n")
        return
    etat["adresse"] = saisie
    sauver_adresse(saisie)
    for port in range(8765, 8775):  # port suivant si une ancienne session l'occupe
        try:
            serveur = Serveur(("127.0.0.1", port), Telecommande)  # ce telephone seulement
            break
        except OSError:
            if port == 8774:
                raise
    threading.Thread(target=serveur.serve_forever, daemon=True).start()
    sys.stdout.write(f"\nOuvrez dans Chrome : http://127.0.0.1:{serveur.server_port}/#{CODE_ACCES}\nCode : {CODE_ACCES}\nCtrl+C pour quitter.\n")
    if shutil.which("termux-clipboard-set"):
        try:
            subprocess.run(["termux-clipboard-set", CODE_ACCES], timeout=10, check=True)
            sys.stdout.write("Code copie : collez-le dans le controleur.\n")
        except (OSError, subprocess.SubprocessError):
            pass
    threading.Thread(target=surveiller, daemon=True).start()
    fil, fin, duree, instant, relancer = None, 0, 0.0, time.time(), False

    def actif():
        return bool(fil and fil.is_alive())

    def lancer():
        nonlocal fil, fin, duree
        arret.clear()
        pause.clear()
        duree = 0.0
        parts.update(acceptees=0, refusees=0)
        etat.update(estime=0.0, par_minute=0.0)
        fin = fin or (time.time() + DUREE_AUTO * 60 if DUREE_AUTO else 0)
        fil = threading.Thread(target=miner, args=(saisie,), daemon=True)
        fil.start()

    try:
        while True:
            while not commandes.empty():
                ordre = commandes.get()
                if ordre == "demarrer":
                    if actif():
                        pause.clear()
                    else:
                        lancer()
                elif ordre == "pause" and actif():
                    pause.set()
                elif ordre == "arreter":
                    arret.set()
                    fin, relancer = 0, False
                elif ordre == "redemarrer":
                    arret.set()
                    relancer = True
                elif ordre == "accepter":
                    etat["accepte"] = True
                elif ordre.startswith("p") and ordre[1:].isdigit():
                    reglage["puissance"] = min(int(ordre[1:]), 100 if etat["accepte"] else etat["limite"])
                elif ordre.startswith("min"):
                    minutes = int(ordre[3:])
                    fin = time.time() + minutes * 60 if minutes else 0
            maintenant = time.time()
            if actif() and not (pause.is_set() or surchauffe.is_set()):
                ecoule = maintenant - instant
                duree += ecoule
                mh_s = float(etat["vitesse"].split()[0])
                etat["estime"] += btc_theorique(mh_s, ecoule)
                etat["par_minute"] = btc_theorique(mh_s, 60)
                etat["temps"] = temps_pour_1_btc(etat["par_minute"])
            else:
                etat["par_minute"] = 0.0
            instant = maintenant
            if fin and maintenant >= fin:
                arret.set()
                fin, relancer = 0, False
                sys.stdout.write("Arret automatique.\n")
            if relancer and not actif():
                relancer = False
                lancer()
            while not journal.empty():
                m = journal.get().strip()
                if m.endswith("MH/s"):
                    etat["vitesse"] = m
                elif m:
                    sys.stdout.write("> " + m + "\n")
                    etat["journal"] = (etat["journal"] + [m])[-6:]
            etat.update(actif=actif(), pause=pause.is_set() or surchauffe.is_set(), puissance=reglage["puissance"], duree=int(duree),
                        reste=max(0, int(fin - time.time())) if fin else 0, **parts)
            time.sleep(0.1)
    except KeyboardInterrupt:
        arret.set()


if __name__ == "__main__":
    mp.freeze_support()
    application()
