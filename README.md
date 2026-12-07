# ASSR Sentinel

> **Responsable : Membre A — Inventaire et CLI** (chaque membre complète la partie de son module)

Outil en ligne de commande pour :
- charger et valider un inventaire de machines (CSV ou JSON) ;
- superviser les services TCP en **mode simulation** (fichier de scénarios) ;
- analyser des journaux SSH et détecter deux types d'attaque (règles R1 et R2) ;
- gérer des incidents (OPEN → IN_PROGRESS → RESOLVED), sauvegardés d'une exécution à l'autre ;
- exporter des rapports CSV, JSON et texte.

## Prérequis

- Python **3.11 ou supérieur** (testé avec 3.11 et 3.13), sous Windows, Linux ou macOS.
- **Aucune dépendance externe** : uniquement la bibliothèque standard (`json`, `csv`, `pathlib`,
  `argparse`, `socket`, `datetime`, `logging`, `ipaddress`, `re`, `collections`, `unittest`).
- Aucun accès Internet nécessaire.

## Installation

```bash
git clone <url-du-depot> assr-sentinel
cd assr-sentinel
python main.py --help        # sous Windows : py main.py --help
```

## Utilisation

### Menu interactif

```bash
python main.py
```

```
1. Charger et valider l'inventaire
2. Exécuter une supervision simulée
3. Analyser les journaux SSH
4. Consulter et mettre à jour les incidents
5. Exporter les rapports
0. Quitter
```

### Commandes (sans menu)

| Commande | Rôle |
|---|---|
| `python main.py tout` | Chaîne complète : inventaire, supervision, logs, exports, résumé |
| `python main.py inventaire [--env production\|test]` | Charge l'inventaire, affiche les anomalies et filtre par environnement |
| `python main.py supervision` | Bilan par machine et global |
| `python main.py logs` | Analyse les journaux, crée les alertes et les incidents |
| `python main.py incidents lister [--statut OPEN]` | Liste les incidents |
| `python main.py incidents afficher INC-0001` | Détail et historique |
| `python main.py incidents statut INC-0001 IN_PROGRESS --commentaire "..."` | Change le statut |
| `python main.py incidents alertes` | Liste les alertes et leur incident |
| `python main.py incidents convertir <id-alerte>` | Convertit une alerte en incident |

Options globales, à placer **avant** la commande :

```bash
python main.py --config autre_config.json tout
python main.py --inventaire recette/inv.csv --logs recette/a.log recette/b.log --scenarios recette/s.json tout
python main.py --incidents /tmp/inc.json --sortie /tmp/rapports tout
```

Codes de sortie : `0` succès, `1` erreur de fichier, de données ou métier, `2` mauvaise
utilisation de la ligne de commande, `130` interruption (Ctrl+C).

## Configuration (`config.json`)

| Clé | Rôle |
|---|---|
| `chemins.inventaire / scenarios / logs / incidents / sortie` | Fichiers d'entrée et de sortie, relatifs au dossier du fichier de configuration |
| `regles.R1.seuil_echecs`, `regles.R1.fenetre_minutes` | R1 : N échecs depuis une même IP en M minutes |
| `regles.R2.seuil_echecs`, `regles.R2.fenetre_minutes` | R2 : succès après au moins N échecs (même compte et même IP) en M minutes |
| `regles.Rx.gravite`, `regles.Rx.actif` | Gravité de l'alerte (LOW/MEDIUM/HIGH/CRITICAL), activation de la règle |
| `supervision.mode` | `simulation` (par défaut) ou `reel` |
| `supervision.cibles_autorisees` | Seules IP contrôlées en mode réel |
| `logs.annee_par_defaut` | Année utilisée pour les lignes syslog, qui ne contiennent pas l'année |
| `incidents.creation_auto` | Crée automatiquement un incident pour chaque nouvelle alerte |
| `rapports.top_ip` | Nombre d'IP affichées dans le classement des échecs |

Un fichier partiel est accepté : les clés absentes prennent leur valeur par défaut.

## Formats de données

Voir `docs/documentation_technique.md` pour le détail. En résumé :
- **Inventaire CSV** : `id,nom,ip,env,services` avec `services = ssh:22:2;http:80` (`nom:port[:délai]`).
- **Scénarios JSON** : `{"resultats": [{"date": "...", "machine": "SRV01", "port": 22, "statut": "UP"}]}`.
- **Journaux SSH** : syslog (`Nov 20 10:00:01 ...`), ISO (`2026-11-20T10:00:01 ...`) ou simple (`2026-11-20 10:00:01;FAILED;compte;ip`).

## Rapports produits (dossier `out/`)

| Fichier | Contenu |
|---|---|
| `supervision.csv` | Un résultat par service |
| `alertes_incidents.json` | Alertes, incidents, compteurs par statut et par règle |
| `anomalies.csv` | Toutes les données rejetées (inventaire, scénarios, lignes de logs) |
| `resume.txt` | Résumé : services indisponibles, IP suspectes, incidents ouverts, anomalies |
| `incidents.json` | Base persistante des alertes et incidents (**ne pas supprimer entre deux démos**) |
| `sentinel.log` | Journal technique de l'application |

Pour repartir de zéro, supprimer `out/incidents.json`.

## Tests

```bash
python -m unittest -v
```

28 tests automatisés dans `tests/`. Le plan de tests complet (14 cas) et les résultats sont dans
`docs/plan_de_tests.md`.

## Scénario de démonstration (environ 8 minutes)

1. `python main.py inventaire` : 6 machines valides, 5 anomalies (doublon, IP .300, port 70000, nom vide, env « prod »).
2. `python main.py supervision` : SRV02 postgresql DOWN, SRV03 imaps ERROR, TST02 sans résultat → ERROR.
3. `python main.py logs` : 4 alertes. R1 sur 203.0.113.45 (dans la fenêtre) mais pas sur 198.51.100.7 (hors fenêtre).
   R2 sur alice, avec bob et carol comme contre-exemples. Fichier vide traité, 2 doublons ignorés.
4. Relancer `python main.py logs` : « 0 nouvelle, 4 déjà connues », donc aucun doublon d'incident.
5. `python main.py incidents statut INC-0001 RESOLVED` : refusé (transition interdite), puis IN_PROGRESS accepté.
6. Changer `regles.R1.fenetre_minutes` à 40 dans `config.json` et relancer `python main.py logs` :
   198.51.100.7 déclenche maintenant R1 (nouvelle alerte, nouvel incident), sans modifier le code.
   Remettre ensuite la valeur 10.
7. `python main.py tout`, puis montrer `out/resume.txt`.

## Limites connues

- Les lignes syslog n'ont pas d'année : l'application prend `logs.annee_par_defaut`. Un journal à
  cheval sur le 31 décembre serait mal daté.
- Le fuseau horaire des dates ISO est ignoré : toutes les dates sont comparées en heure locale « naïve ».
- Seuls les messages `Failed ...` et `Accepted ...` de sshd sont des événements. `Invalid user`,
  `Connection closed`, etc. sont comptés comme « non reconnus ».
- CSV d'inventaire : un champ entre guillemets sur plusieurs lignes n'est pas supporté.
- Mode réel : simple ouverture de connexion TCP, sans identification du service. Il est limité aux IP autorisées.
- Interface uniquement en console (pas d'interface graphique).

## Équipe

| Membre | Responsabilité |
|---|---|
| A | Inventaire, configuration, CLI/menu, intégration, README |
| B | Supervision, scénarios, journal d'équipe, annexe IA |
| C | Journaux SSH, règles R1/R2, jeux de logs de test |
| D | Incidents, persistance, rapports, documentation technique |
