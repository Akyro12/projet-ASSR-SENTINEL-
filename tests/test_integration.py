"""
Tests d'intégration : on lance main.py comme le ferait l'enseignant.
Responsable : Membre A — Inventaire et CLI (intégration), avec toute l'équipe
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent


def lancer(*args):
    return subprocess.run([sys.executable, str(RACINE / "main.py"), *args],
                          cwd=RACINE, capture_output=True, text=True, encoding="utf-8")


class TestIntegration(unittest.TestCase):
    def test_deux_executions_sans_doublon(self):
        with tempfile.TemporaryDirectory() as d:
            options = ["--incidents", str(Path(d) / "inc.json"), "--sortie", str(Path(d) / "out")]
            premiere = lancer(*options, "tout")
            self.assertEqual(premiere.returncode, 0, premiere.stderr)
            nb1 = len(json.loads((Path(d) / "inc.json").read_text(encoding="utf-8"))["incidents"])
            seconde = lancer(*options, "tout")
            self.assertEqual(seconde.returncode, 0, seconde.stderr)
            nb2 = len(json.loads((Path(d) / "inc.json").read_text(encoding="utf-8"))["incidents"])
            self.assertGreater(nb1, 0)
            self.assertEqual(nb1, nb2)
            for nom in ("supervision.csv", "alertes_incidents.json", "anomalies.csv", "resume.txt"):
                self.assertTrue((Path(d) / "out" / nom).is_file())

    def test_fichier_introuvable_code_non_nul(self):
        resultat = lancer("--config", "inexistant.json", "tout")
        self.assertEqual(resultat.returncode, 1)
        self.assertIn("introuvable", resultat.stderr)

    def test_menu_saisie_invalide_puis_quitter(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(RACINE / "main.py"),
                                "--incidents", str(Path(d) / "i.json"), "--sortie", d],
                               cwd=RACINE, input="9\nabc\n1\n\n0\n",
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Choix invalide", r.stdout)
            self.assertIn("Au revoir", r.stdout)


if __name__ == "__main__":
    unittest.main()
