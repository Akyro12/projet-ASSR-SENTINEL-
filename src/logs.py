"""
F3 — Analyse des journaux SSH et règles de détection R1 / R2.

Responsable : Membre C — Journaux et détection

Formats de lignes reconnus
--------------------------
1. syslog classique (sans année : on prend logs.annee_par_defaut de la config)
     Nov 20 10:01:02 srv-web1 sshd[2101]: Failed password for root from 203.0.113.45 port 40001 ssh2
2. syslog horodaté ISO 8601 (le fuseau éventuel est ignoré)
     2026-11-20T14:00:00 srv-db1 sshd[3001]: Accepted publickey for alice from 192.0.2.10 port 50001 ssh2
3. format simple séparé par « ; »
     2026-11-20 15:00:00;FAILED;svc_backup;192.0.2.30      (types : FAILED/ECHEC ou ACCEPTED/SUCCES)

Classement de chaque ligne
--------------------------
- événement     : échec (Failed ...) ou succès (Accepted ...) correctement daté ;
- non reconnue  : ligne qui n'est pas un événement d'authentification connu
                  (Connection closed, session opened, texte libre...) ;
- malformée     : ressemble à un événement mais la date ou l'IP est invalide ;
- vide / commentaire (« # ») : ignorée mais comptée.
Aucune ligne n'est supprimée silencieusement : tout est comptabilisé.

Déduplication des événements (méthode documentée)
-------------------------------------------------
Clé = (texte exact de la ligne, rang d'apparition de ce texte dans son fichier).
- Le même fichier analysé deux fois, ou deux fichiers qui se recouvrent
  (rotation de logs), ne comptent les lignes identiques qu'une fois.
- Deux lignes identiques DANS un même fichier restent deux événements
  (rang 0 et rang 1) : on ne fait pas disparaître de vraies tentatives.

Déduplication des alertes
-------------------------
L'identifiant d'une alerte est calculé à partir de son contenu
(règle + IP [+ compte] + date de début). Ré-analyser les mêmes événements
produit donc exactement les mêmes identifiants : incidents.py refuse
ensuite d'enregistrer deux fois le même identifiant.

L'ordre des lignes dans les fichiers n'a aucune importance : les règles
trient toujours les événements par horodatage.
"""

import ipaddress
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

ECHEC = "FAILED"
SUCCES = "ACCEPTED"

EVENEMENT, NON_RECONNUE, MALFORMEE = "evenement", "non_reconnue", "malformee"

# Indépendant de la langue du système (contrairement à strptime("%b")).
MOIS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

TYPES_SIMPLES = {"FAILED": ECHEC, "FAILURE": ECHEC, "ECHEC": ECHEC,
                 "ACCEPTED": SUCCES, "SUCCESS": SUCCES, "SUCCES": SUCCES}

RE_SYSLOG = re.compile(
    r"^(?P<mois>[A-Z][a-z]{2})\s+(?P<jour>\d{1,2})\s+"
    r"(?P<h>\d{1,2}):(?P<mi>\d{2}):(?P<s>\d{2})\s+(?P<reste>.*)$")
RE_ISO = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<reste>.*)$")
RE_SIMPLE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2});(?P<type>[A-Za-z]+);(?P<compte>[^;]*);(?P<ip>[^;]*)$")

RE_ECHEC = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam|none) for "
    r"(?:invalid user )?(?P<compte>\S*) from (?P<ip>\S+)")
RE_SUCCES = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<compte>\S+) from (?P<ip>\S+)")


class LogsError(Exception):
    """Fichier de journal introuvable."""


# ------------------------------------------------------------------ parsing

def _construire(date, type_, compte, ip):
    ip = (ip or "").strip()
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return MALFORMEE, f"adresse IP invalide : {ip!r}"
    return EVENEMENT, {
        "date": date,
        "type": type_,
        "compte": (compte or "").strip() or None,
        "ip": ip or None,
    }


def analyser_ligne(texte, annee):
    """
    Analyse une ligne (déjà débarrassée des espaces de début/fin).
    Retourne (EVENEMENT, dict) | (NON_RECONNUE, None) | (MALFORMEE, raison).
    """
    # Format 3 : simple
    m = RE_SIMPLE.match(texte)
    if m:
        type_ = TYPES_SIMPLES.get(m["type"].upper())
        if type_ is None:
            return MALFORMEE, f"type d'événement inconnu : {m['type']}"
        try:
            date = datetime.strptime(m["date"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return MALFORMEE, "date invalide"
        return _construire(date, type_, m["compte"], m["ip"])

    # Formats 1 et 2 : on lit d'abord l'horodatage, puis le message
    date, reste = None, None
    m = RE_ISO.match(texte)
    if m:
        reste = m["reste"]
        try:
            date = datetime.fromisoformat(m["date"]).replace(tzinfo=None)
        except ValueError:
            date = None
    else:
        m = RE_SYSLOG.match(texte)
        if m:
            reste = m["reste"]
            try:
                date = datetime(annee, MOIS[m["mois"]], int(m["jour"]),
                                int(m["h"]), int(m["mi"]), int(m["s"]))
            except (KeyError, ValueError):
                date = None

    cible = reste if reste is not None else texte
    me, ms = RE_ECHEC.search(cible), RE_SUCCES.search(cible)
    if not me and not ms:
        return NON_RECONNUE, None
    if date is None:
        return MALFORMEE, "horodatage absent ou invalide"
    type_, trouve = (ECHEC, me) if me else (SUCCES, ms)
    return _construire(date, type_, trouve["compte"], trouve["ip"])


def parse_logs(chemins, annee=2026):
    """
    Lit un ou plusieurs fichiers et retourne un dictionnaire :
      evenements, lignes_lues, lignes_vides, commentaires,
      non_reconnues [(source, texte)], malformees [(source, raison, texte)],
      doublons (int), fichiers {nom: {lignes, evenements}}.
    Lève LogsError si un fichier n'existe pas (rien n'est analysé dans ce cas).
    """
    chemins = [Path(c) for c in chemins]
    manquants = [str(c) for c in chemins if not c.is_file()]
    if manquants:
        raise LogsError("fichier(s) de journal introuvable(s) : " + ", ".join(manquants))

    res = {"evenements": [], "lignes_lues": 0, "lignes_vides": 0, "commentaires": 0,
           "non_reconnues": [], "malformees": [], "doublons": 0, "fichiers": {}}
    deja_vus = set()

    for chemin in chemins:
        stats = {"lignes": 0, "evenements": 0}
        occurrences = Counter()
        # errors="replace" : un octet invalide ne fait pas planter l'analyse.
        with chemin.open(encoding="utf-8", errors="replace") as f:
            for num, brute in enumerate(f, start=1):
                stats["lignes"] += 1
                res["lignes_lues"] += 1
                texte = brute.strip()
                source = f"{chemin.name}:{num}"
                if not texte:
                    res["lignes_vides"] += 1
                    continue
                if texte.startswith("#"):
                    res["commentaires"] += 1
                    continue

                nature, valeur = analyser_ligne(texte, annee)
                if nature == NON_RECONNUE:
                    res["non_reconnues"].append((source, texte))
                    continue
                if nature == MALFORMEE:
                    res["malformees"].append((source, valeur, texte))
                    continue

                cle = (texte, occurrences[texte])
                occurrences[texte] += 1
                if cle in deja_vus:
                    res["doublons"] += 1
                    continue
                deja_vus.add(cle)
                valeur["source"] = source
                res["evenements"].append(valeur)
                stats["evenements"] += 1
        res["fichiers"][str(chemin)] = stats
    return res


# ------------------------------------------------------------- statistiques

def statistiques(evenements, top=3):
    echecs = [e for e in evenements if e["type"] == ECHEC]
    par_ip = Counter(e["ip"] for e in echecs if e["ip"])
    par_compte = Counter(e["compte"] for e in echecs if e["compte"])

    def trier(compteur):  # nombre décroissant, puis ordre alphabétique (résultat stable)
        return sorted(compteur.items(), key=lambda kv: (-kv[1], kv[0]))

    return {
        "total": len(evenements),
        "echecs": len(echecs),
        "succes": len(evenements) - len(echecs),
        "echecs_par_ip": trier(par_ip),
        "echecs_par_compte": trier(par_compte),
        "top_ip": trier(par_ip)[:top],
    }


# ------------------------------------------------------------------ règles

def _ordre(e):
    # Tri chronologique ; à la même seconde, l'échec passe avant le succès.
    return (e["date"], 0 if e["type"] == ECHEC else 1)


def _horo(d):
    return d.strftime("%Y%m%dT%H%M%S")


def _alerte(regle, ident, date, ip, compte, gravite, description, sources):
    return {"id": ident, "regle": regle, "date": date.isoformat(timespec="seconds"),
            "ip": ip, "compte": compte, "gravite": gravite,
            "description": description, "evenements": sources}


def _id_unique(base, deja):
    """Garantit l'unicité tout en restant déterministe (suffixe -2, -3...)."""
    ident, n = base, 1
    while ident in deja:
        n += 1
        ident = f"{base}-{n}"
    deja.add(ident)
    return ident


def regle_r1(evenements, seuil, fenetre_minutes, gravite="HIGH"):
    """
    R1 : au moins `seuil` échecs depuis une même IP en `fenetre_minutes` minutes.
    Fenêtre glissante (deque). Après une alerte, la fenêtre est vidée : une
    rafale de 2 x seuil échecs donne donc 2 alertes, pas une alerte par échec.
    """
    fenetre = timedelta(minutes=fenetre_minutes)
    par_ip = defaultdict(list)
    for e in evenements:
        if e["type"] == ECHEC and e["ip"]:
            par_ip[e["ip"]].append(e)

    alertes, ids = [], set()
    for ip in sorted(par_ip):
        file = deque()
        for e in sorted(par_ip[ip], key=_ordre):
            file.append(e)
            while e["date"] - file[0]["date"] > fenetre:
                file.popleft()
            if len(file) >= seuil:
                debut, fin = file[0]["date"], e["date"]
                comptes = sorted({x["compte"] for x in file if x["compte"]})
                description = (
                    f"{len(file)} échecs depuis {ip} entre {debut:%d/%m/%Y %H:%M:%S} et "
                    f"{fin:%H:%M:%S} (seuil {seuil} en {fenetre_minutes} min) ; "
                    f"comptes visés : {', '.join(comptes) or 'inconnus'}")
                ident = _id_unique(f"R1-{ip}-{_horo(debut)}", ids)
                alertes.append(_alerte("R1", ident, fin, ip, None, gravite, description,
                                       [x["source"] for x in file]))
                file.clear()
    return alertes


def regle_r2(evenements, seuil, fenetre_minutes, gravite="CRITICAL"):
    """
    R2 : connexion réussie précédée d'au moins `seuil` échecs pour le MÊME
    compte et la MÊME IP dans les `fenetre_minutes` minutes avant le succès.
    Les échecs sont « consommés » par un succès : un second succès juste après
    ne redéclenche pas d'alerte avec les mêmes échecs.
    """
    fenetre = timedelta(minutes=fenetre_minutes)
    par_couple = defaultdict(list)
    for e in evenements:
        if e["compte"] and e["ip"]:
            par_couple[(e["compte"], e["ip"])].append(e)

    alertes, ids = [], set()
    for compte, ip in sorted(par_couple):
        echecs = deque()
        for e in sorted(par_couple[(compte, ip)], key=_ordre):
            if e["type"] == ECHEC:
                echecs.append(e)
                continue
            while echecs and e["date"] - echecs[0]["date"] > fenetre:
                echecs.popleft()
            if len(echecs) >= seuil:
                description = (
                    f"connexion réussie de '{compte}' depuis {ip} le {e['date']:%d/%m/%Y %H:%M:%S} "
                    f"après {len(echecs)} échecs en moins de {fenetre_minutes} min (seuil {seuil})")
                ident = _id_unique(f"R2-{compte}-{ip}-{_horo(e['date'])}", ids)
                alertes.append(_alerte("R2", ident, e["date"], ip, compte, gravite, description,
                                       [x["source"] for x in echecs] + [e["source"]]))
            echecs.clear()
    return alertes


def detecter(evenements, regles):
    """Applique les règles actives de la configuration (clé « regles »)."""
    alertes = []
    r1, r2 = regles.get("R1", {}), regles.get("R2", {})
    if r1.get("actif", True):
        alertes += regle_r1(evenements, r1["seuil_echecs"], r1["fenetre_minutes"], r1.get("gravite", "HIGH"))
    if r2.get("actif", True):
        alertes += regle_r2(evenements, r2["seuil_echecs"], r2["fenetre_minutes"], r2.get("gravite", "CRITICAL"))
    return sorted(alertes, key=lambda a: (a["date"], a["id"]))
