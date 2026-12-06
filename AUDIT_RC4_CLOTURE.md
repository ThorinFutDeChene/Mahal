# Mahal — Audit de clôture RC4 (complément de DEV14)

**Base examinée :** `v2.0.0-rc4-dev22`, commit `0d1042a` ; paquet publié en prérelease, 338 764 octets. Le journal de publication du 6 décembre 2026 contient les bilans de 13 suites, soit 395 tests réussis, dont 25 du module graphique et 2 tests d'intégration supplémentaires dans la suite rapports. Le début du journal est tronqué ; ce total n'est pas le total du logiciel. La compilation et le contrôle SHA-256 sont confirmés ; ni l'installation ni un essai USB réel ne le sont.

**Méthode :** confrontation du cahier des charges, de `AUDIT_RC4.md` (DEV14), des notes DEV15–DEV22, de la dernière publication et des extraits de code correspondants du tag DEV22. Revue ciblée des points de jonction : alimentation, ordonnancement, synchronisation, réservations, préparation, collecte F3/FSCK, historique et graphiques. Cette revue ne constitue ni une vérification exhaustive ligne par ligne du moteur, ni un audit de sécurité certifié, ni une recette physique. Le dépôt complet n'a pas pu être cloné dans l'environnement de revue (résolution DNS GitHub indisponible). Les sources du tag ont été consultées via le connecteur GitHub.

## 1. Écarts reproduits ou identifiés dans le code

| Réf. | Priorité | Constat sur DEV22 | Décision DEV23 |
|---|---|---|---|
| A23-01 | P1 | `qualification_history.load_history` ne comptabilise les octets qu'après lecture et normalisation réussies ; les JSON malformés et imports invalides peuvent contourner le budget cumulé. | Réserver la taille plus un octet de contrôle avant lecture ; inclure les erreurs, limiter les lectures et afficher explicitement l'historique partiel. |
| A23-02 | P1 | `comparison.load_history` limite le nombre et la taille individuelle des fichiers, sans plafond cumulé. `protected_history` peut dépasser sa borne en lisant le dernier fichier. | Budget cumulé de 512 Mio dans les deux parcours ; même réservation avant lecture. |
| A23-03 | P1 | Les lecteurs JSON locaux peuvent accepter des clés dupliquées et écraser silencieusement une valeur précédente. Les fichiers peuvent aussi être modifiés pendant leur lecture. | Refus explicite des doublons et des changements détectés sur le descripteur ouvert ; les imports externes gardent leur validation stricte. |
| A23-04 | P1 | `graph_archive.read_series` matérialise toutes les lignes de 64 Mio via `split`, même celles qui ne sont pas des relevés. Un fichier pathologique peut provoquer une forte allocation. | Itération sur le tampon borné et limite supplémentaire de 240 000 lignes ; les limites de 64 Mio et 120 000 relevés restent. Aucun journal supprimé. |
| A23-05 | P1 | Une actualisation asynchrone du graphique peut réactiver le bouton PNG pendant un export en cours. | Verrou logique d'export par fenêtre ; les autres fenêtres restent indépendantes. |

Les modifications DEV23 sont limitées à ces correctifs. Les résultats d'archive déjà obtenus ne sont pas effacés ; un rapport ambigu, illisible ou au-delà du budget peut désormais ne plus entrer dans la synthèse. Le plafond de lecture n'est pas une garantie de consommation RAM maximale : parsing JSON, index de dossiers, objets Python, autres fenêtres et processus peuvent augmenter la mémoire. L'historique incomplet doit rester visible.

## 2. Points non clos — décisions à instruire avant stabilité

| Réf. | Priorité | Limite constatée / question | Suite |
|---|---|---|---|
| A23-06 | P0 | `protected_launch_guard` s'appuie sur les états protégés de création/reprise/vérification/diagnostic. Les résultats F3 et bloc produits par les workers utilisateur, ainsi que les imports, ne deviennent pas des preuves root. Une alerte F3 grave est prise en compte dans l'interface, pas nécessairement par un lancement direct privilégié. | Revoir la persistance et la portée des incidents réellement observés sous contrôle système. Ne jamais promouvoir un JSON utilisateur ou un résultat importé en preuve root. |
| A23-07 | P0 | Le contrôle `parallel_sources` impose un stockage local vérifié en mode parallèle ; la sélection d'une tâche unique contrôle l'ISO mais n'impose pas ce même contrôle pour Documents. Des dossiers Documents/Mahal sur la cible peuvent être perdus ou rendre les exports non fiables. | Protéger la destination des rapports et journaux dès le lancement et avant les frontières d'écriture. Prendre en compte les liens, points de montage, périphériques et sous-dossiers existants ; ne jamais déplacer automatiquement les données. |
| A23-08 | P0 | `power_snapshot` classe un secteur déclaré actif comme AC même si une batterie signale une décharge. Les tests existants imposent ce comportement. Une absence de données sysfs ne prouve pas l'absence de batterie ; la préparation refuse un état inconnu. | Conserver la règle choisie « pas d'arrêt sur le seul pourcentage lorsque secteur confirmé ». Examiner les états contradictoires (chargeur insuffisant, données obsolètes, UPS) et l'usage des profils élargis / formatage ; ne pas changer cette politique sans décision explicite et tests. |
| A23-09 | P1 | Les sorties FSCK de F3 à froid et de préparation sont collectées dans un fichier temporaire avant copie protégée. Une interruption brutale avant copie peut les perdre ; un export utilisateur interrompu n'est pas réconcilié automatiquement. | Prévoir collecte durable progressive et rattrapage des archives protégées ; conserver l'état « non confirmé » si le résultat manque. |
| A23-10 | P1 | Les dossiers d'archives n'ont pas de quota global. Les budgets limitent le travail d'une consultation, pas le volume conservé. | Mesurer l'espace et le coût mémoire, prévoir avertissement et politique d'archivage explicite ; aucun effacement automatique des preuves. |
| A23-11 | P0 | Les contrôles de périphérique et descripteurs réduisent les risques mais ne garantissent pas l'absence de courses externes de hotplug, remontage ou d'autres espaces de noms. Les outils de formatage externes rouvrent les chemins bloc. | Recette sur supports sacrifiables et simulations ciblées ; refuser toute revendication d'exclusion absolue. |
| A23-12 | P1 | Graphiques complets pour les parcours disposant de séries bloc ; pas de courbes temporelles inventées pour les benchmarks dépourvus de ces séries. L'historique logique reste séparé. | Valider le rendu GTK et le coût de la génération ; décider si d'autres profils doivent enregistrer des séries temporelles à l'avenir. |
| A23-13 | P1 | Le registre protégé signale un historique partiel, mais la règle existante de blocage concerne les anomalies graves effectivement identifiées, pas toute erreur de lecture. | Examiner une règle conservatrice distincte pour les historiques système réellement inaccessibles, sans rendre une première installation inutilisable. |

## 3. État de la recette R01–R28

La matrice de DEV14 reste applicable ; les développements DEV15–DEV22 ajoutent une couverture logicielle, pas une validation physique. Pour chaque essai noter version, date, modèle/série du support (privé), capacité en octets, machine pseudonymisée, port/vitesse négociée, format, action, attendu/observé, code retour et chemins des archives. Ne pas publier les identifiants de supports de clients ou les ISO.

| Recette | Contrôle d'acceptation | État |
|---|---|---|
| R01 | Reprise FAT saine ; fichiers conformes conservés, pas de formatage, vérification intégrale. | À réaliser physiquement |
| R02 | FAT incohérente sur image ou support sacrifiable ; aucune réparation implicite, aucun montage RW de reprise. | À réaliser |
| R03 | Divergence stable injectée sur fichier de test ; réparation ciblée uniquement, contrôle complet. | À réaliser |
| R04 | Instabilité simulée ; arrêt et inhibition de l'écriture. | À réaliser |
| R05 | E/S en erreur simulée, déconnexion hors écriture ; état incomplet, nettoyage non destructif. | À réaliser |
| R06 | Fermeture de GTK et relance, arrêt contrôlé de service, reprise explicite et tentative liée. | À réaliser |
| R07 | Batterie et secteur ; événements, seuil bas, réserve estimée, arrêt sûr, pas de coupure volontaire. | DEV15 développé, à réaliser |
| R08 | Deux supports sains distincts, pression mémoire bornée et vérifiable, hystérésis, priorité, reprise progressive. | DEV16 développé, à réaliser |
| R09 | Même ISO, support, port, hôte ; comparer DEV17/DEV18, profils, appels et durées, vérification SHA complète. | DEV17/18 développés, à réaliser |
| R10 | Capacité insuffisante ; refus avant préparation, retrait selon état vérifié. | À réaliser |
| R11 | Benchmarks temporaires sur support sain, contrôle d'identité, annulation et conservation des autres fichiers. | À réaliser |
| R12 | Rapports, historique et PNG après fermeture ; lacunes, unité et cohérence des compteurs. | DEV22 développé, à réaliser |
| R13 | Petite ISO Windows de référence sur USB 2 et USB 3, vérification puis démarrage UEFI. | À réaliser |
| R14 | Master SCCM volumineux sur support sain suffisant, vérification indépendante et démarrage. | À réaliser |
| R15 | Deux empreintes divergentes ; pas de réparation ni de déploiement sur lecture instable. | À réaliser |
| R16 | Lecture ultérieure conforme ; maintien de l'incident antérieur et des liens de reprise. | À réaliser |
| R17 | Diagnostic ciblé sur second poste sans ISO ; montage RO, import, résultat limité au fichier. | DEV10/21 développés, à réaliser |
| R18 | Même support sur autre port/reformaté, autre série, tuple incomplet ; pas de fusion abusive. | À réaliser |
| R19 | Test rapide positif et test complet négatif simulé ; axes distincts. | À réaliser |
| R20 | Annulation avant confirmation ; aucun changement du support. | À réaliser |
| R21 | Modification d'identité/montage simulée ; refus aux frontières destructives. | À réaliser |
| R22 | Création avec fichier divergent ; échec d'intégrité et démarrage non testé. | À réaliser |
| R23 | F3probe favorable malgré alerte grave ; alerte conservée. | À réaliser |
| R24 | F3read avec perte ; le code retour ne supplante pas les compteurs ; journal original conservé. | DEV20 développé, à réaliser |
| R25 | Interruption coopérative d'écriture F3 ; manifeste si durable, pas de verdict conforme. | À réaliser |
| R26 | Lecture froide puis reconnexion physique après retrait sûr ; F3read seul, contrôle brut RO, aucune nouvelle écriture. | À réaliser |
| R27 | F3probe réel compatible, capacité exacte en octets, Go/Gio, unité Module distincte. | À réaliser |
| R28 | Préparation FAT32/exFAT sur clé sacrifiable ; changement de cible simulé avant commande, refus sur montage actif. | DEV19 développé, à réaliser |

## 4. Recettes complémentaires DEV15–DEV23

| Recette | Attendu | État |
|---|---|---|
| R29 | Adaptation batterie : vérifier les seuils et états contradictoires sur mesures sysfs réelles ; sans descendre volontairement jusqu'à l'extinction. | À réaliser |
| R30 | Trace des synchronisations : chaque début suivi d'une fin ou d'une interruption explicitement signalée ; aucune diminution non justifiée des garanties. | À réaliser |
| R31 | Préparation sur secteur, FAT32 puis exFAT, contrôle séparé FSCK, aucun montage/F3 automatique. | À réaliser |
| R32 | F3/FSCK : code non nul, caractères non UTF-8, troncature, arrêt et empreinte de l'archive ; absence de faux succès. | À réaliser |
| R33 | Export/import de qualification sur deux postes : même support, autre série, doublon, variante, fichier altéré, import non authentifié et aucun verdict positif local. | À réaliser |
| R34 | Graphiques : cinq minutes, session complète, zoom, phase, pause, signal noyau indicatif, PNG manuel et automatique, lecture historique, échec d'export indépendant du verdict. | À réaliser |
| R35 | Archives invalides et budget cumulé : dossiers de test temporaires, rapports contradictoires et modifiés ; aucune altération des archives. | Tests DEV23 à compiler |
| R36 | Paquet : version, intégrité, inventaire et comparaison des fichiers extraits, tests de non-régression complets ; installation réelle et démarrage GTK après décision. | Build DEV23 à exécuter |

## 5. Porte de publication et de promotion

DEV23 : vérification des ancrages sur DEV22, tests du module graphique et essais isolés des lecteurs ; suite complète sur Ubuntu exigée. Le script ne réalise aucune installation, aucun formatage, aucune commande USB, aucun lancement d'opération privilégiée. Publication uniquement sur demande explicite via `--publish`, branche `dev` et prérelease ; vérification des actifs téléchargés. La branche `main` reste inchangée.

**RC4 n'est pas validée stable.** Clore les écarts P0, passer les recettes sur matériel identifié, vérifier GTK/Polkit, éjection, reprise, qualification et démarrage UEFI/Secure Boot sur cibles représentatives. Les supports de production et les données non sauvegardées ne doivent jamais servir aux essais destructifs. Les tests de défauts de montage/identité doivent être simulés autant que possible ; aucune coupure électrique volontaire. RC5 (refonte UI) reste distincte de ces exigences.

## 6. Consolidation A23-07 — DEV24

- Consolidation A23-07 : contrôle de stockage en lecture seule avant la création des dossiers et les opérations USB. Vérifie les chemins XDG réellement utilisés par GTK et par le processus non privilégié lancé avec setpriv --reset-env, ainsi que l'arborescence Documents/Mahal (Rapports, Journaux, Benchmarks, Historique, Graphiques, Echanges USB, Imports USB), les répertoires internes XDG connus et le stockage système protégé. Vérification des préfixes existants, liens symboliques, points de montage imbriqués, identifiant de montage du descripteur, périphérique bloc et dépendances sysfs. Les chemins futurs sont contrôlés par leur ancêtre existant. Aucun déplacement de données ni nouvelle commande USB.
- Politique prudente : stockage bloc local non USB uniquement (mêmes types de systèmes de fichiers que le mode parallèle historique). Montages réseau, FUSE, Btrfs/multi-périphériques non vérifiables, tmpfs, overlay, loop et dépendances USB refusés ; des chemins auparavant tolérés en mode simple peuvent être refusés. Les liens valides vers du stockage local restent possibles pour les dossiers, mais les liens brisés, les fichiers de rapport liés ou spéciaux sont refusés. Un stockage de travail sur USB doit être déplacé par l'utilisateur, jamais automatiquement. Cette politique porte sur les archives et données internes, pas sur les ISO situées sur un autre disque USB.
- Frontières du moteur : contrôle avant réservation, au début du service indépendant, avant démontage de la sélection, immédiatement avant GPT et mkfs, et avant remontage RW de reprise/réparation. Contrôles dans le superviseur de benchmarks, dans les workers non privilégiés, et dans les étapes destructives de préparation de volume de test. L'exportateur revalide les destinations avant événements et appendices ; écriture des rapports atomique via descripteur du répertoire, sans ouvrir de lien final ni tronquer un fichier existant. Graphiques et sorties F3/FSCK vérifient également le stockage. Un défaut d'export n'autorise jamais une nouvelle écriture USB et n'efface pas les journaux protégés existants ; les opérations déjà engagées conservent leurs procédures de synchronisation et de démontage.
- Limites : contrôles ponctuels, pas un verrou sur les montages ni une preuve contre les changements externes ou les espaces de noms distincts. Le superviseur contrôle le profil XDG de son exportateur après reset-env, GTK contrôle ses propres chemins ; une modification ultérieure d'un environnement XDG spécifique à la session ne peut pas être garantie par le superviseur. Les sous-dossiers gérés et montages imbriqués sont contrôlés, pas les liens arbitraires ajoutés à tous les fichiers personnels. Pas de quota global, pas de réhabilitation USB, pas de changement des seuils batterie, de la politique mémoire ou des fenêtres de synchronisation. Les sorties de diagnostic autonome choisies explicitement sur un autre poste restent régies par leur propre contrôle. Recette sur Ubuntu et supports sacrifiables nécessaire.

## 7. Consolidation A23-06 — DEV25

- Consolidation A23-06 : le superviseur de qualification crée un reçu système avec une identité matérielle relevée au lancement, un identifiant aléatoire et un canal Unix datagramme privé transmis uniquement au worker non privilégié. Il conserve les anomalies graves des benchmarks, du test bloc, de F3 classique/conservé/à froid et de F3probe, après validation du profil, de la cible et de compteurs/empreintes cohérents. Les compteurs F3 et le verdict natif F3probe sont réinterprétés ; aucun code retour seul ni résultat positif ne constitue une preuve de fiabilité. Les sorties utilisateur, la gestion d'arrêt, les descripteurs de données et les verrous existants restent distincts.
- Reçus protégés par utilisateur : /var/lib/thorinux-cle-usb-v2/<uid>/qualification-incidents/<id>.json, dossier root 0750, fichier root 0640, publication atomique. Un reçu initial incomplet est une alerte, pas un résultat. Le lecteur impose les limites d'archives, refuse les fichiers spéciaux, liens, droits insuffisants et schémas incohérents. L'historique système fusionne ces observations avec les tâches protégées et bloque par précaution création/reprise/réparation sur un tuple matériel exactement concordant. Tests et vérification RO restent possibles. Un registre de reçus partiel ou illisible interdit les déploiements en écriture jusqu'au rétablissement de sa lecture ; les reçus initiaux incomplets restent des alertes, sans blocage global. Aucune réhabilitation automatique. Consultation non privilégiée : mahal --qualification-system-history-json.
- Frontière de confiance : il s'agit d'une déclaration issue du worker utilisateur, reçue et conservée par root, non d'une mesure indépendante authentifiée. Le canal borne les données et ne confère aucune commande privilégiée ; le résultat peut être influencé par l'utilisateur ou son environnement. Les incidents sont des motifs de refus conservateurs, jamais des autorisations. Une identité matérielle incomplète reste non regroupée ; le blocage exact exige une instance noyau vérifiable à l'admission. La relecture fondée sur une référence utilisateur (même ancienne), les archives importées et les rapports locaux éditables ne peuvent créer de reçu système. Les résultats anciens ne sont pas migrés en preuves privilégiées. Une perte du superviseur avant la réception finale laisse un reçu initial non concluant ; pas de garantie face à une modification malveillante de worker, à une coupure ou à un changement de montage externe. Aucun test destructif réel réalisé dans la recette logicielle.
