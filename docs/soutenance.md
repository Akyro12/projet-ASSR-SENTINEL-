# Plan de soutenance (20 min, 6 diapositives maximum)

> **Responsable : toute l'équipe** (chaque membre présente sa partie ; préparation des diapositives coordonnée par le Membre D)

| # | Diapositive | Qui | Durée |
|---|---|---|---|
| 1 | Contexte, objectif, équipe et répartition | A | 0,5 min |
| 2 | Architecture : modules, flux de données, gestion des erreurs | A | 1 min |
| 3 | Inventaire et supervision : validation, anomalies, bilans | B | 0,75 min |
| 4 | Journaux SSH : 3 formats, R1/R2 en fenêtre glissante, déduplication | C | 1 min |
| 5 | Incidents et rapports : cycle de vie, persistance atomique, exports | D | 0,75 min |
| 6 | Tests (28 automatisés, 16 cas), limites, bilan et usage de l'IA | D + tous | 2 min (bilan) |

Diapositives 1 à 5 : 4 min au total (partie « architecture » du cahier des charges).
Ensuite : 8 min de démonstration, 6 min de questions et de modification en direct, 2 min de bilan.

**Démonstration (8 min)** : suivre le « Scénario de démonstration » du README.
C mène les étapes 3, 4 et 6, D l'étape 5, A et B les étapes 1 et 2.

## Questions probables : chacun doit savoir répondre

- Pourquoi les lignes dans le désordre ne posent-elles pas de problème ? (tri dans `_ordre`)
- Que se passe-t-il si on lance deux fois l'analyse ? (identifiants d'alerte déterministes et `alerte_id`)
- Pourquoi `os.replace` dans `sauvegarder()` ?
- Pourquoi un port 70000 fait-il rejeter toute la machine ?
- Comment ajouter une règle R3 « une IP qui tente plusieurs comptes » ? (nouvelle fonction dans `logs.py`, appel dans `detecter`, clé dans `config.json`)
- Expliquer en détail un test, par exemple `test_r1_hors_fenetre_pas_d_alerte`.
