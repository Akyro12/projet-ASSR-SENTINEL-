# Documentation technique — ASSR Sentinel

> **Responsable : Membre D — Incidents et rapports** (sections 3 et 4 relues par le Membre C, section 2 par les Membres A et B)

## 1. Architecture

```
main.py              Menu, commandes argparse, enchaînement des modules     (A)
src/config.py        Lecture, valeurs par défaut et validation de config.json (A)
src/inventory.py     F1 : lecture CSV/JSON, validation, filtre par env       (A)
src/supervision.py   F2 : scénarios, simulation, mode réel, bilans           (B)
src/logs.py          F3 : parsing multi-format, statistiques, R1, R2         (C)
src/incidents.py     F4 : alertes, incidents, transitions, persistance JSON  (D)
src/rapports.py      F5 : exports CSV/JSON, résumé texte                     (D)
```

Flux de données :

```
config.json ─► main.py
inventaire ─► inventory ─► machines ─► supervision (+ scenarios) ─► résultats ─┐
journaux   ─► logs.parse_logs ─► événements ─► logs.detecter ─► alertes        │
                                                    │                           │
                                                    ▼                           ▼
                                   incidents.IncidentStore ◄──► out/incidents.json
                                                    │
                                                    ▼
                               rapports ─► supervision.csv, alertes_incidents.json,
                                           anomalies.csv, resume.txt
```

Les modules ne s'appellent pas entre eux, à une exception près : `supervision` réutilise
`valider_port` et `anomalie` d'`inventory`. C'est `main.py` qui transmet les données d'un
module à l'autre. On peut donc tester chaque module seul.

Gestion des erreurs : chaque module définit **sa** classe d'exception (`ConfigError`,
`InventoryError`, `SupervisionError`, `LogsError`, `IncidentError`). `main.py` les intercepte
toutes. Dans le menu, il affiche le message et continue. En mode commande, il écrit le
message sur la sortie d'erreur et sort avec le code 1. Une erreur imprévue est enregistrée
dans `out/sentinel.log` et n'arrête pas le menu.

## 2. Formats de données

### Machine (sortie de `inventory.load_inventory`)

```python
{"id": "SRV01", "nom": "web1", "ip": "192.168.10.11", "env": "production",
 "services": [{"nom": "ssh", "port": 22, "delai": 2.0}]}
```

Règles de validation : `id`, `nom`, `ip`, `env` obligatoires ; IPv4 valide (module `ipaddress`) ;
`env` ∈ {production, test} ; port entier entre 1 et 65535 ; délai > 0. **Un enregistrement qui
contient au moins une erreur est rejeté en entier**, et chaque erreur produit une anomalie.
En cas d'identifiant dupliqué, la première occurrence valide est gardée.

### Anomalie (structure commune)

```python
{"source": "inventaire.csv", "ligne": 15, "champ": "ip", "message": "adresse IPv4 invalide : ..."}
```

### Résultat de supervision

```python
{"date": "2026-11-20T10:00:00", "machine_id": "SRV02", "machine_nom": "db1", "ip": "...",
 "env": "production", "service": "postgresql", "port": 5432, "statut": "DOWN", "detail": "..."}
```

Pour un même couple (machine, port), le résultat le plus récent l'emporte. Un service
sans résultat est marqué `ERROR` : il n'est jamais ignoré.

### Événement SSH

```python
{"date": datetime(2026, 11, 20, 10, 0, 1), "type": "FAILED" | "ACCEPTED",
 "compte": "root", "ip": "203.0.113.45", "source": "auth.log:3"}
```

### Alerte

```python
{"id": "R1-203.0.113.45-20261120T100001", "regle": "R1", "date": "...", "ip": "...",
 "compte": None, "gravite": "HIGH", "description": "...", "evenements": ["auth.log:3", ...]}
```

Le champ `evenements` garde la trace des lignes de log à l'origine de l'alerte.

### Incident

```python
{"id": "INC-0001", "alerte_id": "R1-...", "regle": "R1", "gravite": "HIGH", "ip": "...",
 "compte": None, "titre": "...", "statut": "OPEN", "cree_le": "...", "modifie_le": "...",
 "historique": [{"date": "...", "de": None, "vers": "OPEN", "commentaire": "..."}]}
```

## 3. Règles de détection

**Tri préalable** : les événements sont toujours triés par horodatage. L'ordre des lignes
dans les fichiers n'a donc pas d'importance. À la même seconde, un échec passe avant un succès.

**R1 : N échecs depuis une même IP en M minutes.** Pour chaque IP, on parcourt les échecs
dans l'ordre chronologique avec une **fenêtre glissante** (`collections.deque`). On ajoute
l'échec courant, puis on retire au début tous les échecs plus vieux que M minutes. Si la
fenêtre contient au moins N échecs, on lève une alerte et on vide la fenêtre. Une longue
rafale produit donc une alerte par paquet de N échecs, et non une alerte par échec.

**R2 : succès après au moins N échecs, même compte et même IP, en M minutes.** Pour chaque
couple (compte, IP), on accumule les échecs. Au moment d'un succès, on retire les échecs
plus vieux que M minutes avant ce succès. S'il en reste au moins N, on lève une alerte.
Dans tous les cas, les échecs sont ensuite « consommés » (fenêtre vidée).

Les seuils N et M de chaque règle sont lus dans `config.json`.

## 4. Déduplication (choix importants)

| Niveau | Problème | Méthode |
|---|---|---|
| Événements | Le même fichier passé deux fois, ou des fichiers qui se recouvrent après une rotation | Clé = (texte exact de la ligne, rang de ce texte dans son fichier). La 1ʳᵉ occurrence d'une ligne dans le fichier A et la 1ʳᵉ occurrence de la même ligne dans le fichier B sont un seul événement. Deux lignes identiques **dans un même fichier** restent deux événements, pour ne pas faire disparaître de vraies tentatives. |
| Alertes | Seconde analyse des mêmes logs | L'identifiant est **calculé à partir du contenu** (règle + IP [+ compte] + date de début). Les mêmes événements donnent les mêmes identifiants. `IncidentStore.ajouter_alertes` ignore un identifiant déjà connu. |
| Incidents | Relance du programme | Un incident garde `alerte_id`. `convertir_alerte` renvoie l'incident existant au lieu d'en créer un autre. |

## 5. Persistance

- Un seul fichier `out/incidents.json` contient les alertes et les incidents.
- Écriture **atomique** : on écrit d'abord un fichier `.tmp`, puis `os.replace`. Si le programme
  plante au milieu de l'écriture, l'ancien fichier reste intact.
- Si le fichier existe mais n'est pas un JSON valide, le programme **refuse de l'écraser** et
  s'arrête avec un message clair. On évite ainsi de perdre l'historique.
- Les identifiants d'incident (`INC-0001`, ...) reprennent après le plus grand identifiant existant.

## 6. Choix techniques

- **Bibliothèque standard uniquement**, comme demandé. `ipaddress` sert à valider les IP de façon
  plus fiable qu'une expression régulière (il rejette `192.168.10.300`).
- **Dictionnaires plutôt que classes** pour les données : ils se sérialisent directement en JSON
  et restent lisibles à l'oral. La seule classe est `IncidentStore`, qui regroupe les données et
  les opérations sur les incidents.
- **Mois syslog convertis par un dictionnaire** et non par `strptime("%b")`, qui dépend de la
  langue du système (sur un poste en français, il attendrait « nov. »).
- **Mode réel limité** aux IP de `supervision.cibles_autorisees`, pour respecter la contrainte « pas de scan ».
- **Commandes argparse en plus du menu** : les tests d'intégration et la recette peuvent lancer
  le programme sans saisie clavier.
