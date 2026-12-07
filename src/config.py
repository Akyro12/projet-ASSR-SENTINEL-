"""
Chargement et validation du fichier de configuration JSON.

Responsable : Membre A — Inventaire et CLI

Principe : on part d'une configuration par défaut (DEFAUTS) et on la
complète avec le contenu de config.json. Ainsi, un fichier de
configuration partiel (par exemple qui ne change que les seuils) reste
valide. Les valeurs sont vérifiées ici une seule fois : les autres
modules peuvent ensuite les utiliser sans re-contrôle.
"""

import json
from copy import deepcopy
from pathlib import Path

GRAVITES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MODES_SUPERVISION = ("simulation", "reel")

DEFAUTS = {
    "chemins": {
        "inventaire": "data/inventaire.csv",
        "scenarios": "data/scenarios.json",
        "logs": ["data/auth.log"],
        "incidents": "out/incidents.json",
        "sortie": "out",
    },
    "regles": {
        "R1": {"actif": True, "seuil_echecs": 5, "fenetre_minutes": 10, "gravite": "HIGH"},
        "R2": {"actif": True, "seuil_echecs": 3, "fenetre_minutes": 10, "gravite": "CRITICAL"},
    },
    "supervision": {"mode": "simulation", "timeout_defaut": 2.0, "cibles_autorisees": []},
    "logs": {"annee_par_defaut": 2026},
    "incidents": {"creation_auto": True},
    "rapports": {"top_ip": 3},
}


class ConfigError(Exception):
    """Configuration absente, illisible ou contenant une valeur incorrecte."""


def _fusionner(base, ajout):
    """Fusion récursive : les valeurs de `ajout` remplacent celles de `base`."""
    resultat = deepcopy(base)
    for cle, valeur in ajout.items():
        if isinstance(valeur, dict) and isinstance(resultat.get(cle), dict):
            resultat[cle] = _fusionner(resultat[cle], valeur)
        else:
            resultat[cle] = valeur
    return resultat


def _entier_positif(valeur, nom):
    # bool est une sous-classe de int en Python : on l'exclut explicitement.
    if isinstance(valeur, bool) or not isinstance(valeur, int) or valeur <= 0:
        raise ConfigError(f"'{nom}' doit être un entier strictement positif (reçu : {valeur!r})")
    return valeur


def _resoudre(base, chemin):
    """Un chemin relatif est interprété depuis le dossier du fichier de configuration."""
    if not isinstance(chemin, str) or not chemin.strip():
        raise ConfigError(f"chemin invalide dans la configuration : {chemin!r}")
    p = Path(chemin)
    return p if p.is_absolute() else base / p


def load_config(path):
    """Lit, complète et valide la configuration. Lève ConfigError en cas de problème."""
    chemin = Path(path)
    if not chemin.is_file():
        raise ConfigError(f"fichier de configuration introuvable : {chemin}")
    try:
        with chemin.open(encoding="utf-8") as f:
            brut = json.load(f)
    except json.JSONDecodeError as e:
        raise ConfigError(
            f"JSON invalide dans {chemin} (ligne {e.lineno}, colonne {e.colno}) : {e.msg}"
        ) from e
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"impossible de lire {chemin} : {e}") from e

    if not isinstance(brut, dict):
        raise ConfigError("la configuration doit être un objet JSON { ... }")

    config = _fusionner(DEFAUTS, brut)

    # --- Règles de détection (seuils modifiables sans toucher au code) ---
    for nom in ("R1", "R2"):
        regle = config["regles"].get(nom)
        if not isinstance(regle, dict):
            raise ConfigError(f"'regles.{nom}' doit être un objet")
        _entier_positif(regle.get("seuil_echecs"), f"regles.{nom}.seuil_echecs")
        _entier_positif(regle.get("fenetre_minutes"), f"regles.{nom}.fenetre_minutes")
        if regle.get("gravite") not in GRAVITES:
            raise ConfigError(f"'regles.{nom}.gravite' doit valoir l'une de : {', '.join(GRAVITES)}")
        regle["actif"] = bool(regle.get("actif", True))

    # --- Supervision ---
    sup = config["supervision"]
    if sup.get("mode") not in MODES_SUPERVISION:
        raise ConfigError(f"'supervision.mode' doit valoir : {' ou '.join(MODES_SUPERVISION)}")
    timeout = sup.get("timeout_defaut")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ConfigError("'supervision.timeout_defaut' doit être un nombre > 0")
    if not isinstance(sup.get("cibles_autorisees"), list):
        raise ConfigError("'supervision.cibles_autorisees' doit être une liste d'adresses IP")

    _entier_positif(config["logs"].get("annee_par_defaut"), "logs.annee_par_defaut")
    _entier_positif(config["rapports"].get("top_ip"), "rapports.top_ip")

    # --- Chemins ---
    base = chemin.resolve().parent
    ch = config["chemins"]
    logs = ch.get("logs")
    if isinstance(logs, str):
        logs = [logs]
    if not isinstance(logs, list):
        raise ConfigError("'chemins.logs' doit être un chemin ou une liste de chemins")
    config["chemins"] = {
        "inventaire": _resoudre(base, ch.get("inventaire")),
        "scenarios": _resoudre(base, ch.get("scenarios")),
        "logs": [_resoudre(base, p) for p in logs],
        "incidents": _resoudre(base, ch.get("incidents")),
        "sortie": _resoudre(base, ch.get("sortie")),
    }
    config["_fichier"] = chemin
    return config
