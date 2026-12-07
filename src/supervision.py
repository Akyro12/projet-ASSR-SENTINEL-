"""
F2 — Supervision des services (mode simulation obligatoire, mode réel facultatif).

Responsable : Membre B — Supervision

Format du fichier de scénarios (JSON) :
    {"resultats": [
        {"date": "2026-11-20T10:00:00", "machine": "SRV01", "port": 22,
         "statut": "UP", "detail": "texte libre facultatif"}
    ]}
  - statut : UP, DOWN ou ERROR ;
  - plusieurs résultats pour un même couple (machine, port) : le plus récent
    (date la plus grande) est retenu ;
  - un service de l'inventaire sans résultat dans le scénario est marqué
    ERROR (« aucun résultat ») : il n'est jamais ignoré silencieusement ;
  - un résultat qui vise une machine/un port absent de l'inventaire
    produit une anomalie et n'est pas compté.

Le fichier de scénarios peut être remplacé sans modifier le code.
"""

import json #convertis donnée en format json
import socket #importe les connexion tcp réseau 
from datetime import datetime #manipule date et heure 
from pathlib import Path # manipule les différents chemin de fichier 
from .inventory import anomalie, valider_port #enregistre les anomalies détecter et vérifie les ports valide 

STATUTS = ("UP", "DOWN", "ERROR")


class SupervisionError(Exception):
    """Fichier de scénarios introuvable ou inutilisable dans son ensemble."""


# ------------------------------------------------------------ mode simulation

def load_scenarios(path): # déclaration de la fonction 
    """Retourne (entrées valides, anomalies)."""
    chemin = Path(path) #transforme le chemin du fichier en path pour permettre d'utiliser les différentes méthodes 

    if not chemin.is_file(): #méthode de path qui vérifie la présence du fichier 
     raise SupervisionError(f"Fichier introuvable : {chemin}") #déclenche l'erreur fichier introuvable si retourne false 

    try:  # Ouvre le fichier et charge son contenu JSON 
        with chemin.open(encoding="utf-8") as fichier: 
            donnees = json.load(fichier)

    except json.JSONDecodeError as erreur:  # Except récupère les erreurs de syntaxe JSON et les stock dans erreur 
        raise SupervisionError(f"JSON invalide à la ligne {erreur.lineno} : {erreur.msg}"   ) from erreur

    except (OSError, UnicodeDecodeError) as erreur:   # Récupère les erreurs d'accès et de lecture du fichier
        raise SupervisionError(f"Impossible de lire le fichier : {erreur}") from erreur
      
    #vérification des données json si il contient une liste ou un dictionnaire 
    
    if isinstance(donnees, dict):
        liste = donnees.get("resultats")  # Si oui, récupère la liste sous la clé "resultats"
    else:
        liste = donnees  # Sinon, utilise directement la liste
    # Vérifie que les résultats sont bien sous forme de liste
    if not isinstance(liste, list):
        raise SupervisionError(f"{chemin} : une liste 'resultats' est attendue")

# Crée deux listes vides : une pour les résultats valides et une pour les anomalies
    entrees, anomalies = [], []

    # Parcourt chaque résultat du JSON en lui attribuant un numéro à partir de 1
    for num, donnees in enumerate(liste, start=1):

    # Fonction qui permet d'ajouter une anomalie avec les informations du résultat concerné
        def signaler(champ, message):
            anomalies.append(anomalie(chemin.name, num, champ, message))

    # Vérifie que le résultat est bien un dictionnaire
        if not isinstance(donnees, dict):
            signaler("-", "résultat qui n'est pas un objet")
            continue

    # Récupère le nom de la machine et supprime les espaces inutiles
        machine = str(donnees.get("machine") or "").strip()

    # Vérifie que le nom de la machine est renseigné
        if not machine:
            signaler("machine", "machine manquante")
            continue
        try:
            port = valider_port(donnees.get("port"))
        except ValueError as erreur:
            signaler("port", str(erreur))
            continue
        statut = str(donnees.get("statut") or "").strip().upper()
        if statut not in STATUTS:
            signaler("statut", f"statut inconnu : {donnees.get('statut')!r} (attendu UP/DOWN/ERROR)")
            continue
        try:
             # Récupère la date, la convertit en objet datetime et retire le fuseau horaire
            date = datetime.fromisoformat(str(donnees.get("date"))).replace(tzinfo=None)
        except ValueError:
            signaler("date", f"date invalide : {donnees.get('date')!r} (format ISO attendu)")   # Enregistre une anomalie si la date n'est pas au bon format 
            continue
            
              # Ajoute le résultat dans la liste des entrées valides
        entrees.append({
            "ligne": num, "date": date, "machine": machine, "port": port,
            "statut": statut, "detail": str(donnees.get("detail") or ""),
        })
    return entrees, anomalies


def _resultat(machine, service, date, statut, detail):  #construit un résultat de supervision pour un service
    return {
        "date": date.isoformat(timespec="seconds") if date else "",
        "machine_id": machine["id"],
        "machine_nom": machine["nom"],
        "ip": machine["ip"],
        "env": machine["env"],
        "service": service["nom"],
        "port": service["port"],
        "statut": statut,
        "detail": detail,
    }


def run_simulation(machines, entrees, source="scenarios"):
    """Associe à chaque service de l'inventaire son résultat le plus récent."""

    # vérifie si un couple n'existe pas déja et Conserve le résultat le plus récent
    plus_recent = {}
    for entree in entrees:
        cle = (entree["machine"], entree["port"])
        if cle not in plus_recent or entree["date"] >= plus_recent[cle]["date"]:
            plus_recent[cle] = entree

    # Prépare les résultats et les services connus
    resultats, connus = [], set()
    for machine in machines:
        for service in machine["services"]:
            cle = (machine["id"], service["port"])
            connus.add(cle)
            resultat = plus_recent.get(cle)
            if resultat is None:
                resultats.append(_resultat(machine, service, None, "ERROR", "aucun résultat dans le scénario"))
            else:
                resultats.append(_resultat(machine, service, resultat["date"], resultat["statut"], resultat["detail"]))

    # Signale les résultats absents de l'inventaire
    anomalies = [
        anomalie(source, resultat["ligne"], "machine/port",
                 f"résultat pour {resultat['machine']}:{resultat['port']} absent de l'inventaire (ignoré)")
        for cle, resultat in sorted(plus_recent.items(), key=lambda element: element[1]["ligne"])
        if cle not in connus
    ]
    return resultats, anomalies

# ----------------------------------------------------- mode réel (facultatif)

def verifier_tcp(ip, port, delai):
    """Tente une simple ouverture de connexion TCP (aucune donnée envoyée)."""
    try:
        with socket.create_connection((ip, port), timeout=delai): # Tente d'établir une connexion TCP avec l'adresse IP et le port
            return "UP", "connexion TCP établie" 
    except ConnectionRefusedError:  # Si la connexion est refusée, le service est considéré comme DOWN 
        return "DOWN", "connexion refusée"
    except TimeoutError:  # Si le délai est dépassé sans réponse, le service est considéré comme DOWN 
        return "DOWN", f"pas de réponse en {delai} s"
    except OSError as erreur: # Pour toute autre erreur réseau, renvoie ERROR
        return "ERROR", f"erreur réseau : {erreur}"


def run_reel(machines, cibles_autorisees):
    """
    Contrôles TCP réels, UNIQUEMENT vers les IP listées dans
    supervision.cibles_autorisees (cahier des charges : pas de scan).
    """
    autorisees = set(cibles_autorisees) # Transforme les IP autorisées en ensemble pour faciliter la vérification 
    resultats = []
    for m in machines:
        for s in m["services"]:    # Récupère la date et l'heure du contrôle 
            date = datetime.now()
            if m["ip"] not in autorisees:   # Vérifie que l'adresse IP est autorisée 
                statut, detail = "ERROR", "cible non autorisée (voir supervision.cibles_autorisees)"
            else:
                statut, detail = verifier_tcp(m["ip"], s["port"], s["delai"])  # Effectue le test de connexion TCP 
            resultats.append(_resultat(m, s, date, statut, detail))    # Ajoute le résultat du contrôle 
    return resultats 


# ------------------------------------------------------------------- bilans

def bilan(resultats):
    """Compte UP/DOWN/ERROR et calcule le taux de disponibilité (0 si aucun service)."""
    compte = {s: 0 for s in STATUTS}    # Initialise les compteurs de chaque statut à 0
    for r in resultats:     # Parcourt les résultats et incrémente le compteur correspondant au statut
        compte[r["statut"]] += 1
    total = len(resultats)
    compte["total"] = total  # Calcule le nombre total de services contrôlés 
    compte["disponibilite"] = round(100 * compte["UP"] / total, 1) if total else 0.0  # Si aucun service n'est contrôlé, retourne 0 pour éviter une division par zéro 
    return compte # Retourne les compteurs et le taux de disponibilité 


def bilan_par_machine(resultats, machines=()):
    """Bilan pour chaque machine (y compris celles sans service)."""
    groupes = {m["id"]: [] for m in machines}
    for r in resultats:
        groupes.setdefault(r["machine_id"], []).append(r)
    return {mid: bilan(liste) for mid, liste in groupes.items()}
