#!/usr/bin/env python3
"""CypherMine sur PC : lance le mineur et ouvre le controleur dans le navigateur.

A placer dans le meme dossier que cyphermine.py, puis : python controleur_pc.py
"""
import multiprocessing as mp
import sys
import webbrowser

import cyphermine as mineur

# Affichage adapte : telephone debout, telephone couche et grand ecran de PC
STYLE = """<style>
html{-webkit-text-size-adjust:100%}
button,input,a{min-height:48px;touch-action:manipulation}
#salle{height:100vh;height:100dvh;bottom:auto}
#menu button{min-height:48px}
@media (orientation:landscape) and (max-height:600px),(min-width:900px){
  #salle{flex-direction:row;justify-content:center;align-items:stretch}
  #salle>svg{width:auto;max-width:62vw;height:100%;flex:0 1 auto}
  #menu{width:360px;max-width:38vw;max-height:100%;border-radius:0;align-self:stretch}
}
</style>"""

ouvrir_serveur = mineur.ouvrir_telecommande


def ouvrir_et_afficher(*args):
    url = ouvrir_serveur(*args)
    mineur.PAGE += STYLE
    webbrowser.open(url)
    return url


if __name__ == "__main__":
    mp.freeze_support()
    if sys.platform not in ("win32", "darwin") and not sys.platform.startswith("linux"):
        sys.exit("Ce controleur est reserve aux ordinateurs.")
    if hasattr(sys, "getandroidapilevel") or "com.termux" in sys.prefix:
        sys.exit("Sur Android, lancez mineur_android.py.")
    mineur.ouvrir_telecommande = ouvrir_et_afficher
    mineur.application()
