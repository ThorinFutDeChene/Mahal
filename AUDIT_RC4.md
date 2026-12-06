# Mahal — Audit de consolidation RC4 DEV14

**Base examinée :** RC4 DEV13, commit `0ef3cf054e7918c474ac99f6800752ee721577b2`.

**Objet :** consolider les protections et la qualification introduites en RC4 DEV1 à DEV13. Il s'agit d'une revue ciblée du code, des parcours et des tests, pas d'une certification de sécurité ou d'une recette USB réelle. La compilation DEV13 et sa publication ont été confirmées par le journal de construction. Les correctifs DEV14 doivent passer l'ensemble de la suite avant publication. Aucun résultat de recette physique DEV14 n'est présumé.

## 1. Correctifs de consolidation

| Écart identifié | Correction DEV14 | Vérification prévue |
| --- | --- | --- |
| Historique F3 classique : un succès déclaré et quelques compteurs pouvaient suffire sans relecture du bilan original. | Reparser les cinq compteurs F3, contrôler leurs types et leur cohérence, les deux codes retour, la synchronisation, le périmètre et le verdict. Une perte mesurée reste une anomalie même si le rapport annonce zéro perte. | Cas conformes, compteurs absents ou contradictoires, pertes malgré succès déclaré, codes retour non nuls ou booléens. |
| Confirmation de synchronisation F3 déduite d'un champ de conseil cache. | Champ explicite `sync_confirmed`, vrai seulement après retour réussi de la synchronisation complète. Pour les anciennes archives, le booléen `cache_drop_requested` est un indice du passage par la synchronisation, pas une preuve d'invalidation du cache. Un échec explicite prime. | Référence de relecture refusée si la synchronisation explicite est fausse ; anciennes références compatibles conservées. |
| Contrôle intégral brut : compteurs de secteurs pas tous vérifiés dans la synthèse positive. | Contrôler aussi les octets conformes, la taille de secteur, le nombre de secteurs divergents et le verdict avant un résultat positif limité. | Rapport contradictoire non concluant. |
| Arrêt d'un parcours F3 à froid après archivage du manifeste. | Aligner le statut terminal du détail sur celui du rapport lors de la réconciliation sans résultat final ; préserver le manifeste et les anomalies déjà enregistrées ; ne jamais déduire une lecture conforme. | Interruption simulée, erreur de transport, résultat final explicite préservé. |
| Nettoyage : changement possible pendant le dernier fsync du répertoire. | Nouveau contrôle de l'identité et du contenu immédiatement après fsync et avant rmdir. | Simulation d'un remplacement du dossier ; le nouveau dossier est conservé. |

Le calcul de l'historique ne modifie pas les anciens rapports. Des archives autrefois affichées comme positives peuvent devenir non concluantes si leurs preuves sont insuffisantes. Les archives utilisateur restent déclaratives ; les journaux système protégés demeurent l'autorité des décisions privilégiées. Un résultat positif limité ne signifie pas un support fiable ni un démarrage réussi.

## 2. Bilan du périmètre RC4

- **Sécurité de cible :** contrôle de l'identité du disque, de l'instance noyau, des volumes, des montages, du SWAP, des dépendances bloc et de la source ISO. Réservation avant opérations concurrentes, ouverture exclusive et descripteur épinglé lorsqu'applicable. Ces contrôles ne prouvent pas l'absence de toute course externe ni de montage dans un autre espace de noms. Les confirmations destructives restent distinctes. Pas de changement global des paramètres du noyau, de réduction de partition ou de f3fix automatique.
- **Création et reprise :** contrôle FAT sans réparation, SHA-256 à froid, classification des divergences, inventaire exhaustif si lecture stable, arrêt borné en cas de lecture instable, réparation dédiée et limitée sans formatage. Les rapports distinguent création, intégrité, état du support et démarrage. La vérification UEFI/Secure Boot réelle reste une recette matérielle.
- **Qualification :** historique distinct par support, diagnostic ciblé et échange interordinateurs, benchmark de fichiers, F3probe rapide, contrôle brut intégral, F3 classique/rétention, F3 à froid, relecture après reconnexion, nettoyage explicite. Les résultats restent distincts par périmètre. F3probe 8/9 et l'adaptateur doivent être validés en conditions réelles. Un cycle démontage/purge/remontage ne garantit pas l'invalidation du cache interne ; une nouvelle instance noyau ne prouve pas une coupure électrique.
- **Alimentation :** le seuil de protection sous 10 % sur batterie et les arrêts coopératifs existent déjà. Ne pas considérer une perte électrique instantanée comme évitable. L'anticipation d'une batterie usée, l'alerte avant travaux longs et le seuil d'avertissement configurable restent à traiter.
- **Performances :** `FlushBatch` déclenche encore `sync -f` sur seuil fixe de volume ou de durée. L'instrumentation existante ne suffit pas à justifier une nouvelle politique optimale. La mesure PSI mémoire `full avg10` est déjà explicite ; les décisions de pause doivent encore être confrontées à MemAvailable, Dirty, Writeback, PSI E/S et à la durée de pression. Aucune réduction des synchronisations de sécurité dans DEV14.

## 3. Matrice de recette R01–R28

Les statuts ci-dessous indiquent la couverture fonctionnelle et les travaux restants. Ils ne constituent pas une validation physique. Les tests de non-régression automatisés sont exécutés par `build.sh` ; une release ne doit être publiée que si la suite complète réussit. Les recettes sur matériels sacrifiables ou supports sains doivent être consignées séparément, avec version, hôte, liaison, support, compteurs, rapport et résultat attendu/observé.

| Recette | Couverture / décision de consolidation | Reste à valider |
| --- | --- | --- |
| R01 – Reprise FAT saine | Contrôle FAT RO, conservation des fichiers conformes. | Reprise réelle sans formatage. |
| R02 – FAT incohérente | Refus avant montage RW, sans réparation automatique. | Image corrompue et support de recette. |
| R03 – Divergence stable | Classement SHA, audit et réparation dédiée limitée. | Injection sur support sain, contrôle final intégral. |
| R04 – Lecture instable | Relecture de confirmation, arrêt et inhibition d'écriture. | Injection reproductible et non-régression. |
| R05 – E/S ou déconnexion | Arrêt, état incomplet, conservation des journaux. | Injection contrôlée, montages et retrait. |
| R06 – Arrêt anormal | Reprise par tâche liée, état persistant ; correction du manifeste F3. | Redémarrage interface/service et interruption simulée. |
| R07 – Batterie et secteur | Seuil de 10 %, moniteur, arrêt sûr. | Alimentation réelle, inconnue, batterie usée ; anticipation à compléter. |
| R08 – Mémoire et E/S | Coordination et mesures présentes. | Ajustement de la politique de pause et simulations ciblées. |
| R09 – Synchronisations | Mesures existantes, seuil fixe conservé. | Comparatif reproductible sur clé saine, puis optimisation prudente. |
| R10 – Capacité insuffisante | Refus avant préparation et retrait sécurisé selon état. | Validation des cas limites physiques. |
| R11 – Benchmark et données | Fichiers temporaires, réservation, confirmations distinctes. | Vérifier les profils, montage concurrent, annulation. |
| R12 – Rapports et graphiques | Rapports, historiques, journaux et mesures existants. | Graphique de session complet, PNG et exactitude des compteurs à finaliser. |
| R13 – Petite ISO de référence | Parcours création et vérification existant. | USB 2.0 et USB 3.2, démarrage réel ; recette non fournie. |
| R14 – Master volumineux de référence | Vérification intégrale indépendante de la création. | Support sain et suffisant, démarrage réel ; recette non fournie. |
| R15 – Deux empreintes différentes | Classification de l'instabilité, pas d'écriture de réparation. | Essai croisé reproduit ou injecté. |
| R16 – Lecture redevenue conforme | Incident conservé, pas de réhabilitation automatique. | Contrôle de persistance sur tâches liées et historique. |
| R17 – Second poste sans ISO | Référence SHA fiable, kit autonome RO, import déclaratif. | Deuxième poste Linux, montage RO et import. |
| R18 – Support suspect reconnecté/reformaté | Association matérielle stricte et alertes persistantes. | Recette de réidentification, identifiants absents ou dupliqués. |
| R19 – Test rapide OK, intégral KO | Axes capacité/qualification indépendants. | Chaîne réelle sur support sacrifiable. |
| R20 – Annulation avant confirmation | Confirmation dédiée et réservations. | Interface, Polkit, aucune écriture. |
| R21 – Cible ou montage modifié | Revalidation des frontières et descripteurs. | Injection de concurrence, changement d'instance. |
| R22 – Création finie, fichier divergent | Intégrité échouée, démarrage non testé. | Rapport et affichage réel. |
| R23 – F3probe positif avec alerte | Historique négatif maintenu. | Vérifier le refus de déploiement. |
| R24 – F3read corrompu malgré succès déclaré | Compteurs originaux reparsés ; perte prioritaire. | Sortie réelle F3, code retour et archive. |
| R25 – Écriture F3 interrompue/incomplète | Couverture et synchronisation exigées, pas de succès. | Annulation et reprise du manifeste selon état. |
| R26 – Deuxième lecture sans réécriture | F3 à froid puis relecture RO ; motifs bruts conservés. | Reconnexion physique réelle, lecture RO, aucune nouvelle écriture. |
| R27 – Unités exactes F3probe | Blocs et octets exacts, Go/Gio, Module séparé. | Sortie réelle du binaire pris en charge. |
| R28 – Cible modifiée avant formatage | Frontières destructives existantes. | Contrôles de concurrence ; le formatage facultatif F3 n'est pas implémenté. |

## 4. Écarts et liste d'attente

Priorité P0 avant validation stable : recettes USB/GTK/Polkit, éjection, arrêt batterie, reprise FAT, diagnostics et réparation, chaîne F3 et essais de démarrage. Les qualifications destructives ne doivent être testées que sur des supports sacrifiables, sauvegardés et identifiés. Le statut du support reste distinct de la capacité et de l'intégrité.

Les axes suivants restent ouverts ; ce document ne les clôture pas :

- Anticipation batterie (alerte avant long test, débranchement, santé inconnue, estimation de durée restante), puis ajustement mesuré des pauses mémoire et de la politique de synchronisation. Comparer les temps et octets depuis le point de contrôle avec les mesures noyau ; préserver la durabilité des points de reprise. Aucun réglage global automatique de cache, swap, pilote ou BIOS.
- Préparation facultative et explicitement destructive d'un volume F3 de test. Le profil à froid exige toujours un volume FAT/exFAT déjà formaté, vide, identifié et sauvegardé. Valider séparément cette extension avant toute intégration.
- Archivage intégral des sorties longues F3 et FSCK, version du paquet pour les tests F3write/F3read, import/export natif des passes F3/brutes, récupération des manifestes lorsque l'archive n'a pas été durablement créée. Les sorties bornées et les imports déclaratifs actuels ne doivent pas être présentés comme une preuve système.
- Historique privilégié global des anomalies de qualification : les archives utilisateur bloquent le déploiement via l'interface mais ne constituent pas une autorité privilégiée. Les vérifications liées aux journaux système protégés sont conservées. Réexaminer la persistance des alertes, la réhabilitation explicite et les limites d'identification, sans effacer l'historique.
- Graphique de session complète, zoom, événements et export PNG ; ergonomie, aide contextuelle et recette finale avant stable.

## 5. Porte de publication DEV14

Vérifier le commit et les blobs audités, compiler tous les modules et l'adaptateur C, exécuter les tests automatisés complets, vérifier le FSCK RO sur une image temporaire ordinaire, construire et extraire le paquet, comparer le contenu installé au code source et contrôler la version ainsi que SHA256SUMS. Publier atomiquement uniquement `dev` et le nouveau tag, puis vérifier les actifs de la prérelease téléchargés. La branche `main` n'est pas modifiée ; aucune installation ni écriture USB n'est lancée par le script. Les essais physiques sont distincts et nécessaires avant la promotion stable.
