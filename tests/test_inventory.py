"""
Tests F1 — inventaire et configuration.
Responsable : Membre A — Inventaire et CLI
"""

import json
import tempfile
import unittest
from pathlib import Path

from src.config import ConfigError, load_config
from src.inventory import InventoryError, filtrer_par_env, load_inventory, valider_port

ENTETE = "id,nom,ip,env,services\n"

 
class TestInventaire(unittest.TestCase):  # Regroupe les tests qui vérifient le fonctionnement de l'inventaire. 
    def setUp(self):    # Prépare un dossier temporaire avant chaque test. 
        self.tmp = tempfile.TemporaryDirectory()
        self.dossier = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ecrire(self, nom, contenu): # Crée un fichier temporaire et écrit le contenu dedans. 
        chemin = self.dossier / nom
        chemin.write_text(contenu, encoding="utf-8")
        return chemin

    def test_lignes_invalides_rejetees_sans_bloquer_les_autres(self):
        chemin = self.ecrire("inv.csv", ENTETE +  # Crée un fichier CSV temporaire avec des lignes correctes et incorrectes. 
                             "A1,web,10.0.0.1,production,ssh:22\n"
                             "A1,doublon,10.0.0.2,production,ssh:22\n"   # id dupliqué
                             "A2,ipko,10.0.0.300,test,ssh:22\n"          # IP invalide
                             "A3,portko,10.0.0.3,test,http:70000\n"      # port hors plage
                             "A4,,10.0.0.4,test,ssh:22\n"                # nom manquant
                             "A5,ok,10.0.0.5,test,ssh:22;http:80:1.5\n")
        machines, anomalies = load_inventory(chemin) # Charge le fichier et récupère les machines acceptées et les anomalies. 
        self.assertEqual([m["id"] for m in machines], ["A1", "A5"])  # Vérifie que seules les machines A1 et A5 ont été conservées.
        self.assertEqual(len(anomalies), 4)   # Vérifie que quatre anomalies ont été détectées.
        self.assertEqual({a["champ"] for a in anomalies}, {"id", "ip", "services", "nom"})   # Vérifie que les anomalies concernent les bons champs. 
        self.assertEqual(machines[1]["services"][1], {"nom": "http", "port": 80, "delai": 1.5}) # Vérifie que le deuxième service de A5 est correctement enregistré.

    def test_inventaire_vide(self):   # Vérifie qu'un fichier sans machine retourne deux listes vides. 
        machines, anomalies = load_inventory(self.ecrire("vide.csv", ENTETE))
        self.assertEqual((machines, anomalies), ([], []))

    def test_fichier_introuvable(self): 
        with self.assertRaises(InventoryError):  # Vérifie qu'une erreur InventoryError est déclenchée si le fichier n'existe pas. 
            load_inventory(self.dossier / "absent.csv")

    def test_json_et_filtre_environnement(self):
        donnees = {"machines": [
            {"id": "P1", "nom": "a", "ip": "10.0.0.1", "env": "production", "services": []},
            {"id": "T1", "nom": "b", "ip": "10.0.0.2", "env": "test",
             "services": [{"nom": "ssh", "port": 22}]}]}
        machines, _ = load_inventory(self.ecrire("inv.json", json.dumps(donnees)))
        self.assertEqual([m["id"] for m in filtrer_par_env(machines, "test")], ["T1"])    # Vérifie que le filtre test conserve uniquement la machine T1.
        self.assertEqual(len(filtrer_par_env(machines, None)), 2)   # Vérifie que None permet de récupérer toutes les machines. 

    def test_valider_port_bornes(self):
        self.assertEqual(valider_port("1"), 1)    # Vérifie que les ports minimum et maximum sont acceptés. 
        self.assertEqual(valider_port(65535), 65535)
        for mauvais in (0, 65536, "abc", None):     # Vérifie que les valeurs incorrectes déclenchent une erreur. 
            with self.assertRaises(ValueError):
                valider_port(mauvais)


class TestConfiguration(unittest.TestCase):
    def test_seuils_modifiables_et_json_invalide(self):
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d) / "c.json"
            ok.write_text('{"regles": {"R1": {"seuil_echecs": 3}}}', encoding="utf-8")
            config = load_config(ok)
            self.assertEqual(config["regles"]["R1"]["seuil_echecs"], 3)
            self.assertEqual(config["regles"]["R1"]["fenetre_minutes"], 10)  # valeur par défaut conservée

            ko = Path(d) / "ko.json"
            ko.write_text('{"regles": ', encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(ko)

            negatif = Path(d) / "neg.json"
            negatif.write_text('{"regles": {"R2": {"seuil_echecs": 0}}}', encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(negatif)


if __name__ == "__main__":
    unittest.main()
