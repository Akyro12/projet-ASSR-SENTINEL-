# Plan de tests

> **Responsable : toute l'équipe** (chaque cas indique son responsable). Consolidation : Membre A.

Exécution des tests automatisés : `python -m unittest -v` depuis la racine (28 tests).

| # | Responsable | Cas testé | Données / action | Résultat attendu | Auto ? | Résultat obtenu |
|---|---|---|---|---|---|---|
| 1 | A | Lignes d'inventaire invalides | doublon, IP .300, port 70000, nom vide | Lignes rejetées, 1 anomalie chacune, les autres chargées | `test_inventory` | OK |
| 2 | A | Inventaire vide | CSV avec seulement l'en-tête | 0 machine, aucun plantage, disponibilité 0 % | `test_inventory` | OK |
| 3 | A | Configuration absente ou JSON invalide | `--config inexistant.json` | Message clair, code de sortie 1 | `test_integration`, `test_inventory` | OK |
| 4 | A | Seuil modifié sans changer le code | `R1.seuil_echecs = 3` dans le JSON | Nouvelle valeur prise en compte, autres valeurs par défaut | `test_inventory` | OK |
| 5 | B | Plusieurs résultats pour un service | 09:00 UP puis 10:00 DOWN | DOWN retenu (le plus récent) | `test_supervision` | OK |
| 6 | B | Service sans résultat / scénario invalide | statut « MAYBE », date « hier », machine inconnue | ERROR pour le service manquant, 3 anomalies, traitement maintenu | `test_supervision` | OK |
| 7 | C | R1 dans la fenêtre, lignes dans le désordre | 5 échecs en 4 min, mélangés | 1 alerte R1 | `test_logs` | OK |
| 8 | C | R1 hors de la fenêtre | 5 échecs espacés de 8 min | Aucune alerte ; alerte si la fenêtre passe à 40 min | `test_logs` | OK |
| 9 | C | R2 positif | 3 échecs puis succès en 3 min | 1 alerte R2 | `test_logs` | OK |
| 10 | C | R2 contre-exemples | succès 28 min après ; succès d'un autre compte | Aucune alerte | `test_logs` | OK |
| 11 | C | Fichier vide, lignes malformées, non reconnues | `vide.log`, date « Nov 31 », IP 999.x | Comptées, pas d'arrêt | `test_logs` | OK |
| 12 | C | Même fichier analysé deux fois | `parse_logs([a, a])` | Les 2 vraies tentatives gardées, 2 doublons ignorés | `test_logs` | OK |
| 13 | D | Transitions de statut | OPEN→RESOLVED, RESOLVED→OPEN, INC-9999 | Refusées avec un message ; OPEN→IN_PROGRESS→RESOLVED accepté | `test_incidents` | OK |
| 14 | D | Persistance et redémarrage | Sauvegarde, relecture, 2 lancements de `main.py tout` | Statut et historique retrouvés, même nombre d'incidents | `test_incidents`, `test_integration` | OK |
| 15 | D | Fichier d'incidents corrompu | `{ corrompu` | Erreur claire, fichier non écrasé | `test_incidents` | OK |
| 16 | A | Menu : saisie invalide | « 9 », « abc », puis 0 | « Choix invalide », retour au menu, sortie propre | `test_integration` | OK |

## Résultat de la dernière exécution

```
$ python -m unittest
............................
----------------------------------------------------------------------
Ran 28 tests in 0.3s

OK
```

Testé avec Python 3.11 et 3.13 sous Linux. **À compléter par l'équipe** : exécution sous Windows ou macOS (date, OS, résultat).

## Recette sur données inédites (à remplir pendant la répétition)

Échangez vos jeux de données : chaque membre fabrique des fichiers « pièges » pour les modules des autres.

| Date | Fichier fourni par | Module testé | Problème trouvé | Corrigé ? |
|---|---|---|---|---|
| | | | | |
