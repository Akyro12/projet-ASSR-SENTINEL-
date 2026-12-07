"""
F5 — Rapports : export CSV de supervision, export JSON des alertes/incidents,
export CSV des anomalies et résumé texte (console + fichier).

Responsable : Membre D — Incidents et rapports

`session` est le dictionnaire tenu par main.py :
    machines, anomalies_inventaire, resultats, anomalies_supervision,
    analyse (résultat de logs.parse_logs + clé "stats"), alertes
Toute clé peut être absente/None si l'étape correspondante n'a pas été lancée.
"""

import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .incidents import STATUTS
from .supervision import bilan

CHAMPS_SUPERVISION = ["date", "machine_id", "machine_nom", "ip", "env",
                      "service", "port", "statut", "detail"]
CHAMPS_ANOMALIES = ["origine", "source", "ligne", "champ", "message"]
MAX_LIGNES_RESUME = 15


def _preparer(chemin):
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    return chemin


def exporter_supervision_csv(resultats, chemin):
    chemin = _preparer(chemin)
    with chemin.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CHAMPS_SUPERVISION, extrasaction="ignore")
        w.writeheader()
        w.writerows(resultats or [])
    return chemin


def exporter_alertes_incidents_json(store, chemin):
    chemin = _preparer(chemin)
    incidents = store.lister()
    contenu = {
        "genere_le": datetime.now().isoformat(timespec="seconds"),
        "nb_alertes": len(store.alertes),
        "nb_incidents": len(incidents),
        "incidents_par_statut": {s: sum(1 for i in incidents if i["statut"] == s) for s in STATUTS},
        "alertes_par_regle": dict(Counter(a["regle"] for a in store.alertes.values())),
        "alertes": store.lister_alertes(),
        "incidents": incidents,
    }
    with chemin.open("w", encoding="utf-8") as f:
        json.dump(contenu, f, ensure_ascii=False, indent=2)
    return chemin


def toutes_anomalies(session):
    """Regroupe les anomalies de toutes les étapes dans une seule liste."""
    lignes = []
    for a in session.get("anomalies_inventaire") or []:
        lignes.append({"origine": "inventaire", **a})
    for a in session.get("anomalies_supervision") or []:
        lignes.append({"origine": "supervision", **a})
    analyse = session.get("analyse") or {}
    for source, raison, _texte in analyse.get("malformees", []):
        fichier, _, num = source.rpartition(":")
        lignes.append({"origine": "logs", "source": fichier, "ligne": num,
                       "champ": "ligne malformée", "message": raison})
    for source, texte in analyse.get("non_reconnues", []):
        fichier, _, num = source.rpartition(":")
        lignes.append({"origine": "logs", "source": fichier, "ligne": num,
                       "champ": "ligne non reconnue", "message": texte[:120]})
    return lignes


def exporter_anomalies_csv(session, chemin):
    chemin = _preparer(chemin)
    with chemin.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CHAMPS_ANOMALIES, extrasaction="ignore")
        w.writeheader()
        w.writerows(toutes_anomalies(session))
    return chemin


def construire_resume(session, store, top=3):
    L = []
    L.append("=" * 70)
    L.append(f"ASSR Sentinel — résumé du {datetime.now():%d/%m/%Y %H:%M:%S}")
    L.append("=" * 70)

    # Inventaire
    machines = session.get("machines")
    if machines is None:
        L.append("[Inventaire] non chargé")
    else:
        L.append(f"[Inventaire] {len(machines)} machine(s) valide(s), "
                 f"{len(session.get('anomalies_inventaire') or [])} anomalie(s)")

    # Supervision
    resultats = session.get("resultats")
    if resultats is None:
        L.append("[Supervision] non exécutée")
    else:
        b = bilan(resultats)
        L.append(f"[Supervision] {b['total']} service(s) : UP {b['UP']} / DOWN {b['DOWN']} / "
                 f"ERROR {b['ERROR']} — disponibilité {b['disponibilite']} %")
        indispo = [r for r in resultats if r["statut"] != "UP"]
        L.append(f"  Services indisponibles : {len(indispo)}")
        for r in indispo:
            L.append(f"   - {r['machine_id']} ({r['machine_nom']}, {r['ip']}) "
                     f"{r['service']}:{r['port']} -> {r['statut']} {('(' + r['detail'] + ')') if r['detail'] else ''}")

    # Journaux
    analyse = session.get("analyse")
    if analyse is None:
        L.append("[Journaux SSH] non analysés")
    else:
        s = analyse["stats"]
        L.append(f"[Journaux SSH] {analyse['lignes_lues']} ligne(s) lue(s), {s['total']} événement(s) "
                 f"({s['echecs']} échec(s), {s['succes']} succès), "
                 f"{len(analyse['non_reconnues'])} non reconnue(s), {len(analyse['malformees'])} malformée(s), "
                 f"{analyse['doublons']} doublon(s) ignoré(s)")
        top_ip = s["top_ip"][:top]
        L.append(f"  Top {top} IP (échecs) : " +
                 (", ".join(f"{ip} ({n})" for ip, n in top_ip) if top_ip else "aucune"))

    # IP suspectes = IP présentes dans au moins une alerte
    suspectes = {}
    for a in store.lister_alertes():
        if a.get("ip"):
            suspectes.setdefault(a["ip"], set()).add(a["regle"])
    L.append(f"[IP suspectes] {len(suspectes)}")
    for ip in sorted(suspectes):
        L.append(f"   - {ip} : règle(s) {', '.join(sorted(suspectes[ip]))}")

    # Incidents
    ouverts = [i for i in store.lister() if i["statut"] != "RESOLVED"]
    L.append(f"[Alertes] {len(store.alertes)} au total")
    L.append(f"[Incidents ouverts] {len(ouverts)} (sur {len(store.incidents)})")
    for i in ouverts:
        L.append(f"   - {i['id']} [{i['statut']}] {i['gravite']} {i['regle']} — {i['titre']}")

    # Anomalies
    anomalies = toutes_anomalies(session)
    L.append(f"[Anomalies détectées] {len(anomalies)}")
    for a in anomalies[:MAX_LIGNES_RESUME]:
        L.append(f"   - {a['origine']} {a['source']}:{a['ligne']} [{a['champ']}] {a['message']}")
    if len(anomalies) > MAX_LIGNES_RESUME:
        L.append(f"   ... et {len(anomalies) - MAX_LIGNES_RESUME} autre(s) (voir anomalies.csv)")
    L.append("=" * 70)
    return "\n".join(L)


def ecrire_texte(texte, chemin):
    chemin = _preparer(chemin)
    chemin.write_text(texte + "\n", encoding="utf-8")
    return chemin


def exporter_tout(session, store, dossier, top=3):
    """Produit les 4 fichiers de rapport dans `dossier` et retourne leurs chemins."""
    dossier = Path(dossier)
    return [
        exporter_supervision_csv(session.get("resultats"), dossier / "supervision.csv"),
        exporter_alertes_incidents_json(store, dossier / "alertes_incidents.json"),
        exporter_anomalies_csv(session, dossier / "anomalies.csv"),
        ecrire_texte(construire_resume(session, store, top), dossier / "resume.txt"),
    ]
