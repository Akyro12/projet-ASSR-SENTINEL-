#!/usr/bin/env python3
"""
ASSR Sentinel — point d'entrée : menu interactif (F6) et commandes.

Responsable : Membre A — Inventaire et CLI
(chaque option du menu appelle le module du membre concerné)

Exemples :
    python main.py                          # menu interactif
    python main.py tout                     # chaîne complète + rapports, sans menu
    python main.py inventaire --env test
    python main.py supervision
    python main.py logs
    python main.py incidents lister --statut OPEN
    python main.py incidents afficher INC-0001
    python main.py incidents statut INC-0001 IN_PROGRESS --commentaire "pris en charge"
    python main.py --config recette/config.json --logs recette/auth.log tout

Codes de sortie : 0 = succès ; 1 = erreur de données/fichier/métier ;
2 = mauvaise utilisation de la ligne de commande ; 130 = interruption (Ctrl+C).
"""

import argparse
import logging
import sys
from pathlib import Path

from src.config import ConfigError, load_config
from src.incidents import STATUTS, IncidentError, IncidentStore
from src.inventory import ENVIRONNEMENTS, InventoryError, filtrer_par_env, load_inventory
from src.logs import LogsError, detecter, parse_logs, statistiques
from src.rapports import construire_resume, exporter_tout
from src.supervision import (SupervisionError, bilan, bilan_par_machine, load_scenarios,
                             run_reel, run_simulation)

ERREURS_METIER = (ConfigError, InventoryError, SupervisionError, LogsError, IncidentError, OSError)
journal = logging.getLogger("sentinel")


class Application:
    """Garde en mémoire les données de la session et enchaîne les modules."""

    def __init__(self, config):
        self.config = config
        self.session = {"machines": None, "anomalies_inventaire": [], "resultats": None,
                        "anomalies_supervision": [], "analyse": None, "alertes": []}
        self.store = IncidentStore(config["chemins"]["incidents"])
        self.store.charger()

    # ----------------------------------------------------- F1 (Membre A)
    def charger_inventaire(self, env=None, afficher=True):
        chemin = self.config["chemins"]["inventaire"]
        machines, anomalies = load_inventory(chemin, self.config["supervision"]["timeout_defaut"])
        self.session["machines"], self.session["anomalies_inventaire"] = machines, anomalies
        journal.info("inventaire %s : %d machines, %d anomalies", chemin, len(machines), len(anomalies))
        if not afficher:
            return
        print(f"\nInventaire : {chemin}")
        if not machines:
            print("  Inventaire vide : aucune machine valide.")
        print(f"  {len(machines)} machine(s) valide(s), {len(anomalies)} anomalie(s)")
        for a in anomalies:
            print(f"  [ANOMALIE] ligne {a['ligne']} — {a['champ']} : {a['message']}")
        selection = filtrer_par_env(machines, env)
        titre = f"environnement « {env} »" if env else "toutes"
        print(f"\nMachines ({titre}) : {len(selection)}")
        for m in selection:
            services = ", ".join(f"{s['nom']}:{s['port']}" for s in m["services"]) or "aucun service"
            print(f"  {m['id']:<8} {m['nom']:<12} {m['ip']:<16} {m['env']:<11} {services}")

    def _inventaire_requis(self):
        if self.session["machines"] is None:
            self.charger_inventaire(afficher=False)

    # ----------------------------------------------------- F2 (Membre B)
    def superviser(self, afficher=True):
        self._inventaire_requis()
        machines = self.session["machines"]
        sup = self.config["supervision"]
        if sup["mode"] == "simulation":
            entrees, anomalies = load_scenarios(self.config["chemins"]["scenarios"])
            resultats, anomalies_inconnues = run_simulation(
                machines, entrees, self.config["chemins"]["scenarios"].name)
            anomalies += anomalies_inconnues
        else:
            resultats, anomalies = run_reel(machines, sup["cibles_autorisees"]), []
        self.session["resultats"], self.session["anomalies_supervision"] = resultats, anomalies
        journal.info("supervision (%s) : %d résultats", sup["mode"], len(resultats))
        if not afficher:
            return
        print(f"\nSupervision (mode {sup['mode']})")
        for mid, b in bilan_par_machine(resultats, machines).items():
            print(f"  {mid:<8} UP {b['UP']}  DOWN {b['DOWN']}  ERROR {b['ERROR']}  "
                  f"(disponibilité {b['disponibilite']} %)")
            for r in resultats:
                if r["machine_id"] == mid and r["statut"] != "UP":
                    print(f"      ! {r['service']}:{r['port']} {r['statut']} {r['detail']}")
        g = bilan(resultats)
        print(f"  GLOBAL : {g['total']} service(s) — UP {g['UP']} / DOWN {g['DOWN']} / "
              f"ERROR {g['ERROR']} — disponibilité {g['disponibilite']} %")
        for a in anomalies:
            print(f"  [ANOMALIE] {a['source']} n°{a['ligne']} — {a['champ']} : {a['message']}")

    # ----------------------------------------------------- F3 (Membre C) + F4 (Membre D)
    def analyser_logs(self, afficher=True):
        cfg = self.config
        analyse = parse_logs(cfg["chemins"]["logs"], cfg["logs"]["annee_par_defaut"])
        analyse["stats"] = statistiques(analyse["evenements"], cfg["rapports"]["top_ip"])
        alertes = detecter(analyse["evenements"], cfg["regles"])
        self.session["analyse"], self.session["alertes"] = analyse, alertes

        nouvelles = self.store.ajouter_alertes(alertes)
        crees = 0
        if cfg["incidents"]["creation_auto"]:
            for a in alertes:
                _, cree = self.store.convertir_alerte(a["id"])
                crees += cree
        self.store.sauvegarder()
        journal.info("logs : %d événements, %d alertes (%d nouvelles), %d incidents créés",
                     len(analyse["evenements"]), len(alertes), len(nouvelles), crees)
        if not afficher:
            return
        s = analyse["stats"]
        print("\nAnalyse des journaux SSH")
        for fichier, st in analyse["fichiers"].items():
            vide = " (fichier vide)" if st["lignes"] == 0 else ""
            print(f"  {Path(fichier).name} : {st['lignes']} ligne(s), {st['evenements']} événement(s){vide}")
        print(f"  Événements : {s['total']} ({s['echecs']} échecs, {s['succes']} succès)")
        print(f"  Lignes non reconnues : {len(analyse['non_reconnues'])} | malformées : "
              f"{len(analyse['malformees'])} | doublons ignorés : {analyse['doublons']}")
        for source, raison, _ in analyse["malformees"]:
            print(f"    malformée {source} : {raison}")
        print(f"  Top {cfg['rapports']['top_ip']} IP (échecs) :")
        for ip, n in s["top_ip"]:
            print(f"    {ip:<18} {n}")
        print("  Échecs par compte : " + (", ".join(f"{c} ({n})" for c, n in s["echecs_par_compte"]) or "aucun"))
        r1, r2 = cfg["regles"]["R1"], cfg["regles"]["R2"]
        print(f"  Règles : R1 = {r1['seuil_echecs']} échecs/IP en {r1['fenetre_minutes']} min ; "
              f"R2 = succès après {r2['seuil_echecs']} échecs en {r2['fenetre_minutes']} min")
        print(f"  Alertes détectées : {len(alertes)} (dont {len(nouvelles)} nouvelle(s), "
              f"{len(alertes) - len(nouvelles)} déjà connue(s)) — incidents créés : {crees}")
        for a in alertes:
            print(f"    [{a['gravite']}] {a['id']} : {a['description']}")

    # ----------------------------------------------------- F5 (Membre D)
    def exporter(self):
        if self.session["machines"] is None:
            self.charger_inventaire(afficher=False)
        if self.session["resultats"] is None:
            self.superviser(afficher=False)
        if self.session["analyse"] is None:
            self.analyser_logs(afficher=False)
        top = self.config["rapports"]["top_ip"]
        fichiers = exporter_tout(self.session, self.store, self.config["chemins"]["sortie"], top)
        print("\nRapports générés :")
        for f in fichiers:
            print(f"  {f}")
        print()
        print(construire_resume(self.session, self.store, top))

    # ----------------------------------------------------- F4 (Membre D) — affichage
    @staticmethod
    def afficher_incident(inc, detail=False):
        print(f"  {inc['id']} [{inc['statut']:<11}] {inc['gravite']:<8} {inc['regle']}  "
              f"créé {inc['cree_le']}  modifié {inc['modifie_le']}")
        print(f"      {inc['titre']}")
        if detail:
            print(f"      alerte : {inc['alerte_id']}")
            for h in inc["historique"]:
                print(f"      {h['date']} : {h['de'] or '-'} -> {h['vers']}  {h.get('commentaire', '')}")

    def lister_incidents(self, statut=None):
        incidents = self.store.lister(statut)
        print(f"\nIncidents{' ' + statut if statut else ''} : {len(incidents)}")
        for inc in incidents:
            self.afficher_incident(inc)

    def lister_alertes(self):
        alertes = self.store.lister_alertes()
        print(f"\nAlertes enregistrées : {len(alertes)}")
        for a in alertes:
            inc = self.store.incident_pour_alerte(a["id"])
            lien = inc["id"] if inc else "pas d'incident"
            print(f"  {a['id']} [{a['gravite']}] -> {lien}")


# ===================================================================== menu

class Quitter(Exception):
    pass


def demander(message):
    try:
        return input(message).strip()
    except EOFError:  # entrée standard fermée (Ctrl+D / Ctrl+Z)
        raise Quitter() from None


def executer(action, *args):
    """Exécute une action du menu sans jamais faire planter le programme."""
    try:
        action(*args)
    except ERREURS_METIER as e:
        print(f"\nErreur : {e}")
    except Exception as e:  # filet de sécurité : on journalise et on continue
        journal.exception("erreur inattendue")
        print(f"\nErreur inattendue ({type(e).__name__}) : {e} — détails dans sentinel.log")


def menu_incidents(app):
    while True:
        print("\n--- Incidents ---\n1. Lister les incidents\n2. Afficher un incident\n"
              "3. Changer le statut d'un incident\n4. Lister les alertes\n"
              "5. Convertir une alerte en incident\n0. Retour")
        choix = demander("Votre choix : ")
        if choix == "0":
            return
        if choix == "1":
            statut = demander(f"Filtrer par statut ({'/'.join(STATUTS)}, vide = tous) : ").upper() or None
            executer(app.lister_incidents, statut)
        elif choix == "2":
            ident = demander("Identifiant (ex. INC-0001) : ")
            executer(lambda: app.afficher_incident(app.store.obtenir(ident), detail=True))
        elif choix == "3":
            ident = demander("Identifiant : ")
            nouveau = demander(f"Nouveau statut ({'/'.join(STATUTS)}) : ")
            commentaire = demander("Commentaire (facultatif) : ")

            def changer():
                inc = app.store.changer_statut(ident, nouveau, commentaire)
                app.store.sauvegarder()
                print(f"Statut mis à jour : {inc['id']} -> {inc['statut']}")
            executer(changer)
        elif choix == "4":
            executer(app.lister_alertes)
        elif choix == "5":
            alerte_id = demander("Identifiant de l'alerte : ")

            def convertir():
                inc, cree = app.store.convertir_alerte(alerte_id)
                app.store.sauvegarder()
                print(("Incident créé : " if cree else "Incident déjà existant : ") + inc["id"])
            executer(convertir)
        else:
            print("Choix invalide : tapez un chiffre de 0 à 5.")


def menu(app):
    print(f"ASSR Sentinel — configuration : {app.config['_fichier']}")
    while True:
        print("\n===== MENU =====\n1. Charger et valider l'inventaire\n"
              "2. Exécuter une supervision simulée\n3. Analyser les journaux SSH\n"
              "4. Consulter et mettre à jour les incidents\n5. Exporter les rapports\n0. Quitter")
        choix = demander("Votre choix : ")
        if choix == "0":
            print("Au revoir.")
            return
        if choix == "1":
            env = demander(f"Filtrer par environnement ({'/'.join(ENVIRONNEMENTS)}, vide = tous) : ").lower()
            if env and env not in ENVIRONNEMENTS:
                print(f"Environnement inconnu : {env}")
                continue
            executer(app.charger_inventaire, env or None)
        elif choix == "2":
            executer(app.superviser)
        elif choix == "3":
            executer(app.analyser_logs)
        elif choix == "4":
            menu_incidents(app)
        elif choix == "5":
            executer(app.exporter)
        else:
            print("Choix invalide : tapez un chiffre de 0 à 5.")


# ============================================================ ligne de commande

def construire_parser():
    p = argparse.ArgumentParser(prog="assr-sentinel",
                                description="Supervision, analyse de journaux SSH et gestion d'incidents.")
    p.add_argument("--config", default="config.json", help="fichier de configuration JSON")
    p.add_argument("--inventaire", help="remplace chemins.inventaire")
    p.add_argument("--scenarios", help="remplace chemins.scenarios")
    p.add_argument("--logs", nargs="+", help="remplace chemins.logs (un ou plusieurs fichiers)")
    p.add_argument("--incidents", help="remplace chemins.incidents")
    p.add_argument("--sortie", help="remplace chemins.sortie (dossier des rapports)")

    sub = p.add_subparsers(dest="commande")
    sub.add_parser("menu", help="menu interactif (par défaut)")
    pi = sub.add_parser("inventaire", help="charger et afficher l'inventaire")
    pi.add_argument("--env", choices=ENVIRONNEMENTS)
    sub.add_parser("supervision", help="supervision simulée")
    sub.add_parser("logs", help="analyser les journaux SSH")
    sub.add_parser("tout", help="chaîne complète + export des rapports")

    pinc = sub.add_parser("incidents", help="consulter / modifier les incidents")
    act = pinc.add_subparsers(dest="action", required=True)
    act.add_parser("lister").add_argument("--statut", choices=STATUTS)
    act.add_parser("afficher").add_argument("id")
    ps = act.add_parser("statut")
    ps.add_argument("id")
    ps.add_argument("nouveau", help="IN_PROGRESS ou RESOLVED")
    ps.add_argument("--commentaire", default="")
    act.add_parser("convertir").add_argument("alerte_id")
    act.add_parser("alertes")
    return p


def appliquer_surcharges(config, args):
    ch = config["chemins"]
    if args.inventaire:
        ch["inventaire"] = Path(args.inventaire)
    if args.scenarios:
        ch["scenarios"] = Path(args.scenarios)
    if args.logs:
        ch["logs"] = [Path(x) for x in args.logs]
    if args.incidents:
        ch["incidents"] = Path(args.incidents)
    if args.sortie:
        ch["sortie"] = Path(args.sortie)


def configurer_journal(dossier):
    try:
        Path(dossier).mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(Path(dossier) / "sentinel.log", encoding="utf-8")
    except OSError:
        return
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    journal.addHandler(handler)
    journal.setLevel(logging.INFO)


def main(argv=None):
    args = construire_parser().parse_args(argv)
    try:
        config = load_config(args.config)
        appliquer_surcharges(config, args)
        configurer_journal(config["chemins"]["sortie"])
        app = Application(config)

        commande = args.commande or "menu"
        if commande == "menu":
            menu(app)
        elif commande == "inventaire":
            app.charger_inventaire(args.env)
        elif commande == "supervision":
            app.superviser()
        elif commande == "logs":
            app.analyser_logs()
        elif commande == "tout":
            app.charger_inventaire()
            app.superviser()
            app.analyser_logs()
            app.exporter()
        elif commande == "incidents":
            if args.action == "lister":
                app.lister_incidents(args.statut)
            elif args.action == "afficher":
                app.afficher_incident(app.store.obtenir(args.id), detail=True)
            elif args.action == "statut":
                inc = app.store.changer_statut(args.id, args.nouveau, args.commentaire)
                app.store.sauvegarder()
                print(f"Statut mis à jour : {inc['id']} -> {inc['statut']}")
            elif args.action == "convertir":
                inc, cree = app.store.convertir_alerte(args.alerte_id)
                app.store.sauvegarder()
                print(("Incident créé : " if cree else "Incident déjà existant : ") + inc["id"])
            elif args.action == "alertes":
                app.lister_alertes()
        return 0
    except ERREURS_METIER as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, Quitter):
        print("\nInterrompu.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
