"""
F1 — Inventaire : chargement et validation des machines (CSV ou JSON).

Responsable : Membre A — Inventaire et CLI

Format CSV (séparateur virgule, en-tête obligatoire) :
    id,nom,ip,env,services
    SRV01,web1,192.168.10.11,production,ssh:22:2;http:80:3
  - colonne « services » : liste « nom:port[:delai] » séparée par « ; »
    (délai en secondes, facultatif : valeur par défaut de la config) ;
  - les lignes vides et celles qui commencent par « # » sont ignorées.

Format JSON :
    {"machines": [{"id": "SRV01", "nom": "web1", "ip": "192.168.10.11",
                   "env": "production",
                   "services": [{"nom": "ssh", "port": 22, "delai": 2}]}]}
  (une liste JSON directe de machines est aussi acceptée).

Règle de gestion : un enregistrement invalide est rejeté EN ENTIER
(une machine avec un port 70000 n'est pas chargée à moitié), une anomalie
est enregistrée pour chaque problème, et le traitement continue.
En cas d'identifiant dupliqué, la première occurrence valide est conservée.
"""

import csv
import ipaddress
import json
from pathlib import Path

ENVIRONNEMENTS = ("production", "test")
CHAMPS_OBLIGATOIRES = ("id", "nom", "ip", "env")


class InventoryError(Exception):
    """Erreur bloquante : fichier introuvable, illisible ou format non supporté."""


def anomalie(source, ligne, champ, message):
    """Structure commune à tous les modules pour décrire une donnée rejetée."""
    return {"source": str(source), "ligne": ligne, "champ": champ, "message": message}


# ---------------------------------------------------------------- validations

def valider_ip(valeur):
    """Retourne l'IPv4 normalisée, ou None si elle est invalide."""
    try:
        return str(ipaddress.IPv4Address(str(valeur).strip()))
    except (ipaddress.AddressValueError, ValueError):
        return None


def valider_port(valeur):
    """Retourne le port sous forme d'entier, ou lève ValueError avec un message clair."""
    if valeur is None or str(valeur).strip() == "":
        raise ValueError("port manquant")
    if isinstance(valeur, bool):
        raise ValueError(f"port invalide : {valeur!r}")
    try:
        port = int(str(valeur).strip())
    except ValueError:
        raise ValueError(f"port non numérique : {valeur!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} hors de la plage 1-65535")
    return port


def _services_depuis_texte(texte):
    """Transforme « ssh:22:2;http:80 » en liste de dictionnaires (non encore validés)."""
    services = []
    for morceau in (texte or "").split(";"):
        morceau = morceau.strip()
        if not morceau:
            continue
        parties = [p.strip() for p in morceau.split(":")]
        if len(parties) not in (2, 3):
            raise ValueError(f"service mal formé : {morceau!r} (attendu nom:port[:delai])")
        services.append({
            "nom": parties[0],
            "port": parties[1],
            "delai": parties[2] if len(parties) == 3 else None,
        })
    return services


def _valider_service(brut, delai_defaut):
    if not isinstance(brut, dict):
        raise ValueError(f"service invalide : {brut!r}")
    nom = str(brut.get("nom") or "").strip()
    if not nom:
        raise ValueError("service sans nom")
    port = valider_port(brut.get("port"))
    delai = brut.get("delai", brut.get("timeout"))
    if delai is None or str(delai).strip() == "":
        delai = float(delai_defaut)
    else:
        try:
            delai = float(delai)
        except (TypeError, ValueError):
            raise ValueError(f"délai invalide pour le service {nom} : {delai!r}") from None
        if delai <= 0:
            raise ValueError(f"délai du service {nom} doit être > 0")
    return {"nom": nom, "port": port, "delai": delai}


def valider_machine(brut, source, ligne, ids_vus, delai_defaut=2.0):
    """
    Valide un enregistrement brut.
    Retourne (machine, []) si tout est correct, sinon (None, [anomalies...]).
    `ids_vus` (dict id -> ligne) sert à détecter les doublons.
    """
    anomalies = []

    def signaler(champ, message):
        anomalies.append(anomalie(source, ligne, champ, message))

    if not isinstance(brut, dict):
        signaler("-", "l'enregistrement n'est pas un objet")
        return None, anomalies

    valeurs = {}
    for champ in CHAMPS_OBLIGATOIRES:
        v = brut.get(champ)
        valeurs[champ] = "" if v is None else str(v).strip()
        if not valeurs[champ]:
            signaler(champ, "champ manquant ou vide")

    ip = None
    if valeurs["ip"]:
        ip = valider_ip(valeurs["ip"])
        if ip is None:
            signaler("ip", f"adresse IPv4 invalide : {valeurs['ip']}")

    env = valeurs["env"].lower()
    if env and env not in ENVIRONNEMENTS:
        signaler("env", f"environnement inconnu : {valeurs['env']} (attendu : {', '.join(ENVIRONNEMENTS)})")

    services_bruts = brut.get("services")
    if services_bruts is None:
        services_bruts = []
    elif isinstance(services_bruts, str):
        try:
            services_bruts = _services_depuis_texte(services_bruts)
        except ValueError as e:
            signaler("services", str(e))
            services_bruts = []
    elif not isinstance(services_bruts, list):
        signaler("services", "la liste des services doit être une liste")
        services_bruts = []

    services = []
    for s in services_bruts:
        try:
            services.append(_valider_service(s, delai_defaut))
        except ValueError as e:
            signaler("services", str(e))

    ident = valeurs["id"]
    if ident and ident in ids_vus:
        signaler("id", f"identifiant dupliqué : {ident} (déjà défini ligne {ids_vus[ident]})")

    if anomalies:
        return None, anomalies

    ids_vus[ident] = ligne
    return {
        "id": ident,
        "nom": valeurs["nom"],
        "ip": ip,
        "env": env,
        "services": services,
    }, []


# ------------------------------------------------------------------- lecture

def _lire_csv(chemin):
    """Retourne une liste de (numéro de ligne réel, dictionnaire brut)."""
    with chemin.open(encoding="utf-8-sig", newline="") as f:
        lignes = [
            (num, texte) for num, texte in enumerate(f, start=1)
            if texte.strip() and not texte.lstrip().startswith("#")
        ]
    if not lignes:
        return []
    lecteur = csv.DictReader([texte for _, texte in lignes])
    entetes = [(h or "").strip().lower() for h in (lecteur.fieldnames or [])]
    manquantes = [c for c in CHAMPS_OBLIGATOIRES if c not in entetes]
    if manquantes:
        raise InventoryError(f"{chemin} : colonnes manquantes dans l'en-tête : {', '.join(manquantes)}")
    lecteur.fieldnames = entetes
    # La i-ème ligne de données correspond à lignes[i] (lignes[0] = en-tête).
    return [(lignes[i][0], ligne) for i, ligne in enumerate(lecteur, start=1)]


def _lire_json(chemin):
    try:
        with chemin.open(encoding="utf-8") as f:
            donnees = json.load(f)
    except json.JSONDecodeError as e:
        raise InventoryError(f"JSON invalide dans {chemin} (ligne {e.lineno}) : {e.msg}") from e
    if isinstance(donnees, dict):
        donnees = donnees.get("machines")
    if not isinstance(donnees, list):
        raise InventoryError(f"{chemin} : une liste 'machines' est attendue")
    return list(enumerate(donnees, start=1))


def load_inventory(path, delai_defaut=2.0):
    """
    Charge l'inventaire.
    Retourne (machines_valides, anomalies). Lève InventoryError si le fichier
    est inutilisable dans son ensemble.
    """
    chemin = Path(path)
    if not chemin.is_file():
        raise InventoryError(f"fichier d'inventaire introuvable : {chemin}")

    try:
        suffixe = chemin.suffix.lower()
        if suffixe == ".csv":
            enregistrements = _lire_csv(chemin)
        elif suffixe == ".json":
            enregistrements = _lire_json(chemin)
        else:
            raise InventoryError(f"format non supporté : {chemin.name} (.csv ou .json attendu)")
    except (OSError, UnicodeDecodeError) as e:
        raise InventoryError(f"impossible de lire {chemin} : {e}") from e

    machines, anomalies, ids_vus = [], [], {}
    for ligne, brut in enregistrements:
        machine, problemes = valider_machine(brut, chemin.name, ligne, ids_vus, delai_defaut)
        anomalies.extend(problemes)
        if machine is not None:
            machines.append(machine)
    return machines, anomalies


def filtrer_par_env(machines, env=None):
    """Sans env : toutes les machines. Sinon, seulement celles de l'environnement donné."""
    if not env:
        return list(machines)
    env = env.strip().lower()
    return [m for m in machines if m["env"] == env]
