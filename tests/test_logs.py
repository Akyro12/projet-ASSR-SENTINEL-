"""
Tests F3 — journaux SSH, règles R1/R2, déduplication.
Responsable : Membre C — Journaux et détection
"""

import tempfile
import unittest
from pathlib import Path

from src.logs import (ECHEC, MALFORMEE, NON_RECONNUE, SUCCES, analyser_ligne, detecter,
                      parse_logs, regle_r1, regle_r2)


def echec(heure, ip="203.0.113.1", compte="root"):
    return f"Nov 20 {heure} srv sshd[1]: Failed password for {compte} from {ip} port 1 ssh2"


def succes(heure, ip="203.0.113.1", compte="root"):
    return f"Nov 20 {heure} srv sshd[1]: Accepted password for {compte} from {ip} port 1 ssh2"


class TestLogs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dossier = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def fichier(self, nom, lignes):
        chemin = self.dossier / nom
        chemin.write_text("\n".join(lignes) + ("\n" if lignes else ""), encoding="utf-8")
        return chemin

    def evenements(self, lignes):
        return parse_logs([self.fichier("a.log", lignes)])["evenements"]

    # --- parsing
    def test_trois_formats_reconnus(self):
        n1, e1 = analyser_ligne(echec("10:00:00"), 2026)
        n2, e2 = analyser_ligne("2026-11-20T10:00:00 h sshd[1]: Accepted publickey for bob from 10.0.0.1 port 2 ssh2", 2026)
        n3, e3 = analyser_ligne("2026-11-20 10:00:00;FAILED;carol;10.0.0.2", 2026)
        self.assertEqual((n1, n2, n3), ("evenement",) * 3)
        self.assertEqual((e1["type"], e2["type"], e3["type"]), (ECHEC, SUCCES, ECHEC))
        self.assertEqual((e1["compte"], e1["ip"], e1["date"].year), ("root", "203.0.113.1", 2026))

    def test_lignes_malformees_et_non_reconnues_comptees(self):
        res = parse_logs([self.fichier("a.log", [
            "n'importe quoi",
            "Nov 20 10:00:00 srv sshd[1]: Connection closed by 1.2.3.4",
            echec("10:00:00", ip="999.0.0.1"),
            "Nov 31 10:00:00 srv sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
            "",
            echec("10:00:01"),
        ])])
        self.assertEqual(len(res["non_reconnues"]), 2)
        self.assertEqual(len(res["malformees"]), 2)
        self.assertEqual(len(res["evenements"]), 1)
        self.assertEqual(res["lignes_vides"], 1)
        self.assertEqual(analyser_ligne("bla", 2026)[0], NON_RECONNUE)
        self.assertEqual(analyser_ligne(echec("25:00:00"), 2026)[0], MALFORMEE)

    def test_fichier_vide(self):
        res = parse_logs([self.fichier("vide.log", [])])
        self.assertEqual((res["lignes_lues"], res["evenements"]), (0, []))
        self.assertEqual(detecter(res["evenements"], {"R1": {"seuil_echecs": 1, "fenetre_minutes": 1},
                                                      "R2": {"seuil_echecs": 1, "fenetre_minutes": 1}}), [])

    # --- R1
    def test_r1_dans_la_fenetre_meme_dans_le_desordre(self):
        ev = self.evenements([echec("10:04:00"), echec("10:00:00"), echec("10:03:00"),
                              echec("10:01:00"), echec("10:02:00")])
        alertes = regle_r1(ev, seuil=5, fenetre_minutes=10)
        self.assertEqual(len(alertes), 1)
        self.assertEqual(alertes[0]["id"], "R1-203.0.113.1-20261120T100000")

    def test_r1_hors_fenetre_pas_d_alerte(self):
        ev = self.evenements([echec(f"10:{m:02d}:00") for m in (0, 8, 16, 24, 32)])
        self.assertEqual(regle_r1(ev, seuil=5, fenetre_minutes=10), [])
        # en changeant seulement le paramètre, l'alerte apparaît
        self.assertEqual(len(regle_r1(ev, seuil=5, fenetre_minutes=40)), 1)

    # --- R2
    def test_r2_succes_apres_echecs(self):
        ev = self.evenements([echec("12:00:00"), echec("12:01:00"), echec("12:02:00"), succes("12:03:00")])
        self.assertEqual(len(regle_r2(ev, seuil=3, fenetre_minutes=10)), 1)

    def test_r2_contre_exemples(self):
        trop_tard = self.evenements([echec("12:00:00"), echec("12:01:00"), echec("12:02:00"), succes("12:30:00")])
        self.assertEqual(regle_r2(trop_tard, 3, 10), [])
        autre_compte = self.evenements([echec("12:00:00"), echec("12:01:00"), echec("12:02:00"),
                                        succes("12:03:00", compte="alice")])
        self.assertEqual(regle_r2(autre_compte, 3, 10), [])

    # --- déduplication
    def test_meme_fichier_analyse_deux_fois(self):
        chemin = self.fichier("a.log", [echec("10:00:00"), echec("10:00:00")])  # 2 vraies tentatives
        res = parse_logs([chemin, chemin])
        self.assertEqual(len(res["evenements"]), 2)   # les deux tentatives sont conservées
        self.assertEqual(res["doublons"], 2)          # la seconde lecture est ignorée

    def test_identifiants_d_alertes_stables(self):
        lignes = [echec(f"10:0{m}:00") for m in range(5)]
        regles = {"R1": {"seuil_echecs": 5, "fenetre_minutes": 10}, "R2": {"seuil_echecs": 3, "fenetre_minutes": 10}}
        ids1 = [a["id"] for a in detecter(self.evenements(lignes), regles)]
        ids2 = [a["id"] for a in detecter(self.evenements(list(reversed(lignes))), regles)]
        self.assertEqual(ids1, ids2)


if __name__ == "__main__":
    unittest.main()
