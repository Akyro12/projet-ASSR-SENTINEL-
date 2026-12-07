"""
Tests F2 — supervision simulée.
Responsable : Membre B — Supervision
"""

import json
import tempfile
import unittest
from pathlib import Path

from src.supervision import SupervisionError, bilan, load_scenarios, run_simulation

MACHINES = [
    {"id": "M1", "nom": "web", "ip": "10.0.0.1", "env": "production",
     "services": [{"nom": "ssh", "port": 22, "delai": 2.0}, {"nom": "http", "port": 80, "delai": 2.0}]},
    {"id": "M2", "nom": "db", "ip": "10.0.0.2", "env": "test",
     "services": [{"nom": "pg", "port": 5432, "delai": 2.0}]},
]


class TestSupervision(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dossier = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def scenario(self, resultats):
        chemin = self.dossier / "s.json"
        chemin.write_text(json.dumps({"resultats": resultats}), encoding="utf-8")
        return load_scenarios(chemin)

    def test_resultat_le_plus_recent_et_service_sans_resultat(self):
        entrees, anomalies = self.scenario([
            {"date": "2026-11-20T09:00:00", "machine": "M1", "port": 80, "statut": "UP"},
            {"date": "2026-11-20T10:00:00", "machine": "M1", "port": 80, "statut": "DOWN"},
            {"date": "2026-11-20T10:00:00", "machine": "M1", "port": 22, "statut": "UP"},
        ])
        self.assertEqual(anomalies, [])
        resultats, _ = run_simulation(MACHINES, entrees)
        statuts = {(r["machine_id"], r["port"]): r["statut"] for r in resultats}
        self.assertEqual(statuts[("M1", 80)], "DOWN")    # le plus récent l'emporte
        self.assertEqual(statuts[("M2", 5432)], "ERROR")  # absent du scénario : jamais ignoré
        b = bilan(resultats)
        self.assertEqual((b["UP"], b["DOWN"], b["ERROR"], b["total"]), (1, 1, 1, 3))

    def test_entrees_invalides_et_machine_inconnue(self):
        entrees, anomalies = self.scenario([
            {"date": "2026-11-20T10:00:00", "machine": "M1", "port": 22, "statut": "PEUT-ETRE"},
            {"date": "hier", "machine": "M1", "port": 22, "statut": "UP"},
            {"date": "2026-11-20T10:00:00", "machine": "M1", "port": 99999, "statut": "UP"},
            {"date": "2026-11-20T10:00:00", "machine": "ZZ", "port": 22, "statut": "UP"},
        ])
        self.assertEqual(len(anomalies), 3)
        _, inconnues = run_simulation(MACHINES, entrees)
        self.assertEqual(len(inconnues), 1)

    def test_bilan_vide_sans_division_par_zero(self):
        self.assertEqual(bilan([])["disponibilite"], 0.0)

    def test_json_invalide(self):
        chemin = self.dossier / "ko.json"
        chemin.write_text("{ pas du json", encoding="utf-8")
        with self.assertRaises(SupervisionError):
            load_scenarios(chemin)


if __name__ == "__main__":
    unittest.main()
