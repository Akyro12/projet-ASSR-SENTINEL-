"""
Tests F4/F5 — incidents, transitions, persistance, rapports.
Responsable : Membre D — Incidents et rapports
"""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.incidents import IncidentError, IncidentStore
from src.rapports import construire_resume, exporter_tout

ALERTE = {"id": "R1-10.0.0.9-20261120T100000", "regle": "R1", "date": "2026-11-20T10:04:00",
          "ip": "10.0.0.9", "compte": None, "gravite": "HIGH", "description": "test", "evenements": []}


class TestIncidents(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.chemin = Path(self.tmp.name) / "incidents.json"
        self.store = IncidentStore(self.chemin)
        self.store.charger()
        self.store.ajouter_alertes([ALERTE])
        self.inc, _ = self.store.convertir_alerte(ALERTE["id"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_transitions_autorisees_et_interdites(self):
        with self.assertRaises(IncidentError):
            self.store.changer_statut(self.inc["id"], "RESOLVED")      # saut interdit
        self.store.changer_statut(self.inc["id"], "IN_PROGRESS")
        self.store.changer_statut(self.inc["id"], "RESOLVED")
        with self.assertRaises(IncidentError):
            self.store.changer_statut(self.inc["id"], "OPEN")          # pas de retour arrière
        self.assertEqual(len(self.inc["historique"]), 3)

    def test_identifiant_inconnu_ne_cree_rien(self):
        with self.assertRaises(IncidentError):
            self.store.changer_statut("INC-9999", "IN_PROGRESS")
        with self.assertRaises(IncidentError):
            self.store.convertir_alerte("alerte-qui-n-existe-pas")
        self.assertEqual(len(self.store.incidents), 1)

    def test_pas_de_doublon(self):
        self.assertEqual(self.store.ajouter_alertes([ALERTE]), [])
        inc2, cree = self.store.convertir_alerte(ALERTE["id"])
        self.assertFalse(cree)
        self.assertEqual(inc2["id"], self.inc["id"])

    def test_persistance_entre_deux_executions(self):
        self.store.changer_statut(self.inc["id"], "IN_PROGRESS", "pris en charge")
        self.store.sauvegarder()
        relu = IncidentStore(self.chemin)
        relu.charger()
        inc = relu.obtenir(self.inc["id"])
        self.assertEqual(inc["statut"], "IN_PROGRESS")
        self.assertEqual(inc["historique"][-1]["commentaire"], "pris en charge")
        self.assertIn("cree_le", inc)
        self.assertIn("modifie_le", inc)
        self.assertEqual(relu._prochain_id(), "INC-0002")

    def test_fichier_corrompu_non_ecrase(self):
        self.chemin.write_text("{ corrompu", encoding="utf-8")
        with self.assertRaises(IncidentError):
            IncidentStore(self.chemin).charger()
        self.assertEqual(self.chemin.read_text(encoding="utf-8"), "{ corrompu")


class TestRapports(unittest.TestCase):
    def test_exports_et_resume_session_vide(self):
        with tempfile.TemporaryDirectory() as d:
            store = IncidentStore(Path(d) / "i.json")
            session = {"machines": None, "resultats": [
                {"date": "", "machine_id": "M1", "machine_nom": "web", "ip": "10.0.0.1", "env": "test",
                 "service": "ssh", "port": 22, "statut": "DOWN", "detail": "x"}]}
            fichiers = exporter_tout(session, store, Path(d) / "out")
            self.assertEqual(len(fichiers), 4)
            with open(fichiers[0], encoding="utf-8", newline="") as f:
                lignes = list(csv.DictReader(f))
            self.assertEqual(lignes[0]["statut"], "DOWN")
            contenu = json.loads(fichiers[1].read_text(encoding="utf-8"))
            self.assertEqual(contenu["nb_incidents"], 0)
            self.assertIn("non chargé", construire_resume({}, store))


if __name__ == "__main__":
    unittest.main()
