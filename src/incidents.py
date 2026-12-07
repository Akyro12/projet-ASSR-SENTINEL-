"""
F4 — Alertes et incidents, avec persistance JSON (F5).

Responsable : Membre D — Incidents et rapports

Cycle de vie d'un incident (aucune autre transition n'est permise) :
    OPEN  ->  IN_PROGRESS  ->  RESOLVED

Anti-doublons :
- les alertes sont stockées par identifiant (dict) : la même alerte
  détectée lors d'une seconde analyse n'est pas ajoutée deux fois ;
- un incident mémorise l'identifiant de son alerte : convertir deux fois
  la même alerte renvoie l'incident existant au lieu d'en créer un autre.

Persistance : un seul fichier JSON {"alertes": [...], "incidents": [...]}.
L'écriture passe par un fichier temporaire puis un remplacement atomique
(os.replace) : un plantage pendant la sauvegarde ne corrompt pas les données.
Un fichier existant mais illisible n'est JAMAIS écrasé : on s'arrête avec
une erreur claire pour ne pas perdre l'historique.
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path

STATUTS = ("OPEN", "IN_PROGRESS", "RESOLVED")
TRANSITIONS = {"OPEN": ("IN_PROGRESS",), "IN_PROGRESS": ("RESOLVED",), "RESOLVED": ()}


class IncidentError(Exception):
    """Erreur métier : incident/alerte inconnu, transition interdite, fichier corrompu."""


def maintenant():
    return datetime.now().isoformat(timespec="seconds")


class IncidentStore:
    def __init__(self, chemin):
        self.chemin = Path(chemin)
        self.alertes = {}    # id -> alerte
        self.incidents = {}  # id -> incident

    # ------------------------------------------------------------ persistance
    def charger(self):
        if not self.chemin.exists():
            self.alertes, self.incidents = {}, {}
            return
        try:
            with self.chemin.open(encoding="utf-8") as f:
                donnees = json.load(f)
        except json.JSONDecodeError as e:
            raise IncidentError(
                f"fichier d'incidents illisible ({self.chemin}, ligne {e.lineno}) : il n'a pas été "
                f"modifié. Corrigez-le ou déplacez-le avant de relancer.") from e
        except (OSError, UnicodeDecodeError) as e:
            raise IncidentError(f"impossible de lire {self.chemin} : {e}") from e
        if not isinstance(donnees, dict):
            raise IncidentError(f"{self.chemin} : format inattendu (objet JSON attendu)")
        self.alertes = {a["id"]: a for a in donnees.get("alertes", [])
                        if isinstance(a, dict) and "id" in a}
        self.incidents = {i["id"]: i for i in donnees.get("incidents", [])
                          if isinstance(i, dict) and "id" in i}

    def sauvegarder(self):
        self.chemin.parent.mkdir(parents=True, exist_ok=True)
        temporaire = self.chemin.with_name(self.chemin.name + ".tmp")
        contenu = {
            "version": 1,
            "sauvegarde_le": maintenant(),
            "alertes": sorted(self.alertes.values(), key=lambda a: (a["date"], a["id"])),
            "incidents": sorted(self.incidents.values(), key=lambda i: i["id"]),
        }
        with temporaire.open("w", encoding="utf-8") as f:
            json.dump(contenu, f, ensure_ascii=False, indent=2)
        os.replace(temporaire, self.chemin)

    # ---------------------------------------------------------------- alertes
    def ajouter_alertes(self, alertes):
        """Ajoute les alertes inconnues ; retourne la liste des nouvelles."""
        nouvelles = []
        for a in alertes:
            if a["id"] not in self.alertes:
                self.alertes[a["id"]] = dict(a)
                nouvelles.append(a)
        return nouvelles

    def lister_alertes(self):
        return sorted(self.alertes.values(), key=lambda a: (a["date"], a["id"]))

    # -------------------------------------------------------------- incidents
    def incident_pour_alerte(self, alerte_id):
        for inc in self.incidents.values():
            if inc["alerte_id"] == alerte_id:
                return inc
        return None

    def _prochain_id(self):
        numeros = [int(i[4:]) for i in self.incidents if re.fullmatch(r"INC-\d+", i)]
        return f"INC-{max(numeros, default=0) + 1:04d}"

    def convertir_alerte(self, alerte_id):
        """Crée l'incident lié à une alerte. Retourne (incident, créé: bool)."""
        alerte_id = alerte_id.strip()
        if alerte_id not in self.alertes:
            raise IncidentError(f"alerte inconnue : {alerte_id}")
        existant = self.incident_pour_alerte(alerte_id)
        if existant is not None:
            return existant, False
        alerte = self.alertes[alerte_id]
        date = maintenant()
        incident = {
            "id": self._prochain_id(),
            "alerte_id": alerte_id,
            "regle": alerte["regle"],
            "gravite": alerte["gravite"],
            "ip": alerte.get("ip"),
            "compte": alerte.get("compte"),
            "titre": alerte["description"],
            "statut": "OPEN",
            "cree_le": date,
            "modifie_le": date,
            "historique": [{"date": date, "de": None, "vers": "OPEN",
                            "commentaire": "création depuis l'alerte"}],
        }
        self.incidents[incident["id"]] = incident
        return incident, True

    def lister(self, statut=None):
        if statut is not None and statut not in STATUTS:
            raise IncidentError(f"statut inconnu : {statut} (valeurs : {', '.join(STATUTS)})")
        return [i for i in sorted(self.incidents.values(), key=lambda x: x["id"])
                if statut is None or i["statut"] == statut]

    def obtenir(self, ident):
        cle = (ident or "").strip().upper()
        if cle not in self.incidents:
            raise IncidentError(f"incident inconnu : {ident}")
        return self.incidents[cle]

    def changer_statut(self, ident, nouveau, commentaire=""):
        incident = self.obtenir(ident)
        nouveau = (nouveau or "").strip().upper()
        if nouveau not in STATUTS:
            raise IncidentError(f"statut inconnu : {nouveau} (valeurs : {', '.join(STATUTS)})")
        actuel = incident["statut"]
        if nouveau not in TRANSITIONS[actuel]:
            permis = ", ".join(TRANSITIONS[actuel]) or "aucune (incident clos)"
            raise IncidentError(f"transition interdite : {actuel} -> {nouveau} (autorisée : {permis})")
        date = maintenant()
        incident["historique"].append({"date": date, "de": actuel, "vers": nouveau,
                                       "commentaire": commentaire})
        incident["statut"] = nouveau
        incident["modifie_le"] = date
        return incident
