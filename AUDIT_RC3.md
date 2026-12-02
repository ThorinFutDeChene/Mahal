# Mahal V2 — Audit de consolidation RC3

**Base contrôlée :** `v2.0.0-rc3-dev20`, dépôt public `ThorinFutDeChene/Mahal`.
**Correctif proposé :** `2.0.0-rc3-dev21`, préversion DEV, pas une promotion STABLE.

## 1. Périmètre et preuves

Contrôle de concordance Git blob SHA-1 sur 17 fichiers de la DEV20 publiée : neuf modules Python, quatre documents (README, CHANGELOG, RELEASE_NOTES, cahier des charges), le script de construction et trois fichiers d'installation. Les empreintes concordent avec les fichiers locaux. Relance de la suite intégrée DEV20 : 353 tests réussis. Relecture ciblée du moteur privilégié, des sélections et reprises, du registre de tâches, du protocole d'arrêt batterie, du gestionnaire de mises à jour et de l'archivage. Ce travail n'est ni un pentest exhaustif ni une certification de sécurité.

## 2. Constats et corrections DEV21

| Référence | Constat sur DEV20 | Traitement DEV21 | Validation |
|---|---|---|---|
| A01 | Le contrôle SWAP explicite de `ensure_selected` était limité au nouveau sélecteur. Une reprise issue d'un checkpoint emprunte encore la branche historique. | Contrôler le SWAP dans les deux branches et avant/après nettoyage de reprise. Refuser les entrées SWAP illisibles ou non identifiables. Ne jamais désactiver le SWAP. | Tests fichier de swap, périphérique bloc, autre disque, chemin échappé, état inconnu, reprise historique. |
| A02 | Les contrôles d'identité existaient déjà mais la vérification des montages avant `parted` et `mkfs.fat` se fondait sur l'inventaire `lsblk`, et les métadonnées de partition n'étaient pas systématiquement comparées à ce stade. | `destructive_boundary` revalide l'identité du disque, le SWAP, les montages `lsblk` et `/proc/self/mountinfo`, ainsi que l'instantané du volume sélectionné ou nouvellement préparé. Contrôle avant les commandes destructives ; aucune écriture en cas de refus. | Tests des montages résiduels/bind mounts, des changements d'identité, de PARTUUID et du SWAP tardif ; chemin `perform` simulé jusqu'à `parted`/`mkfs.fat`. |
| A03 | `source_not_on_target` se limitait à `st_dev` ; un montage FUSE peut exposer un autre numéro de périphérique. | Vérifier aussi l'arborescence des montages de la cible, avec résolution du chemin ISO et des liens symboliques. | Test avec numéro de périphérique distinct et chemin d'ISO dans le montage ; refus du lien symbolique vers cette ISO. |
| A04 | L'alimentation était vérifiée avant téléchargement, mais pas de nouveau juste avant APT. | Refaire le contrôle après téléchargement et validation, avant APT. Si batterie <10 % hors secteur, refuser de lancer APT et conserver la version installée. Une installation APT déjà engagée n'est pas interrompue. | Test du changement d'alimentation pendant le téléchargement et du verrou global. |

Aucun changement des algorithmes de copie/vérification, des seuils mémoire et batterie ou du parallélisme. Aucune purge des archives, migration des checkpoints ou modification de la branche `main`.

## 3. Validation logicielle

Suite DEV21 : 364 tests (191 moteur et superviseurs, 15 diagnostic, 27 mise à jour, 17 ports, 37 benchmark, 22 rapports, 16 surveillance, 16 progression, 23 comparatif). Les 11 nouveaux tests sont ciblés sur les constats ci-dessus. Les tests simulent les opérations de disque : aucune clé physique n'est formatée dans le conteneur.

## 4. Recette sur Ubuntu MATE à réaliser

Avant de commencer : sauvegarder les supports ; utiliser deux clés de recette dont le contenu peut être effacé, une ISO Windows/SCCM compatible et une alimentation secteur stable. Conserver les rapports de chaque étape. Ne pas interrompre volontairement une création importante ou la clé Carrefour de production. Les cas de swap, de montage complexe et de changement de cible sont couverts par simulations ; ne pas créer un swap sur une clé de production pour les tester.

| ID | Test | Critère d'acceptation | État |
|---|---|---|---|
| R01 | Mise à jour DEV20 vers DEV21 depuis l'interface, aucune tâche active | Confirmation, Polkit, installation, redémarrage, version correcte et archives conservées | À tester |
| R02 | Lancer Mahal hors connexion et refuser une mise à jour disponible | Version locale utilisable ; aucune installation lors du refus | À tester |
| R03 | Diagnostic des ports avec une clé USB 3, dont port USB 2 si disponible | Vitesse négociée exacte, topologie et cartographie lisibles ; pas de benchmark implicite | À tester |
| R04 | Sélectionner une clé de recette trop petite pour une ISO valide | Refus avant formatage ; message rouge lisible ; éjection confirmée ou avertissement | À tester |
| R05 | Création CheckPay sur clé de recette | SHA-256 conforme ; statistiques, montage, nettoyage, retrait et journal cohérents | À tester |
| R06 | Deux créations de recette distinctes, même ISO autorisée | Deux onglets ; pas de double réservation ; priorité et pause ciblées ; fermeture GUI sans arrêt du service | À tester |
| R07 | Annuler proprement une tâche pendant que l'autre continue | Synchronisation/démontage ; retrait si confirmé ; autre tâche intacte ; onglet fermé ; reprise explicite possible | À tester |
| R08 | Reprise après interruption contrôlée dans un environnement de recette | Onglets interrompus distincts ; aucun dialogue de reprise automatique ; reprise dans le même onglet et sans formatage si checkpoint valide | À tester |
| R09 | Protection batterie sous 10 % hors secteur, sur données sacrifiables uniquement | Arrêt coopératif avant extinction si possible, état persistant, reprise après retour secteur ; ne pas provoquer de coupure brutale pour forcer le test | À tester |
| R10 | Benchmark séquentiel et petits fichiers, puis comparaison | SHA-256, nettoyage, latences, débit, mode de lecture ; comparaison de protocoles compatibles | À tester |
| R11 | Redémarrage après tâches terminées, annulées et interrompues | Onglets cohérents, historiques et rapports préservés | À tester |
| R12 | Amorçage UEFI et Secure Boot sur machine isolée de recette | Boot réel confirmé sans lancer de déploiement SCCM involontaire | À tester |

Contrôle CLI sans écriture sur les clés : `mahal --version`, `mahal --self-test`, `mahal --power-status`, `mahal --list-usb`. Ne pas appeler les commandes internes privilégiées directement.

## 5. Limites et points ouverts

- La recette GTK, Polkit, systemd, UDisks2, batterie et USB sur matériel réel n'est pas réalisée ici. Pas de validation du boot par la seule vérification de fichiers. Les tests automatisés réussis ne remplacent pas R01–R12.
- Les contrôles supplémentaires diminuent la fenêtre entre identification et écriture sans éliminer toute course avec un débranchement, un remontage externe ou un autre espace de noms de montage. À étudier avant STABLE : prise exclusive des périphériques, identité par descripteur et protection des stockages indirects (loop, FUSE, multi-périphériques, partitions système et répertoires utilisateur). Ne pas prétendre que l'éjection logique prouve le débranchement physique.
- La batterie est une protection coopérative, non une garantie d'arrêt en cas de coupure soudaine, batterie mal mesurée ou E/S bloquée. Un seuil insuffisant peut empêcher la finalisation. L'alimentation inconnue n'est pas assimilée à une batterie vide.
- La vérification des mises à jour repose toujours sur HTTPS, GitHub et SHA-256. Signature indépendante, validation des clés et durcissement du helper privilégié restent au chantier RC6. Pas d'installation sans supervision.
- Capacité FAT32 estimée d'après la capacité annoncée, sans preuve de capacité flash réelle. F3 et les tests de contrefaçon restent au chantier RC4 ; ils ne devront jamais être lancés implicitement sur des données de production.
- L'interface conserve le périmètre Windows/SCCM GPT/EFI/FAT32 UEFI x86-64. Les ISO hybrides Linux, WIM >4 Gio, multiboot et clonage restent des évolutions ultérieures.

**Décision :** publier DEV21 en préversion sur `dev`. Clôturer RC3 seulement après recette suffisante et traitement des anomalies bloquantes. La RC4 (contrôle de capacité réelle/F3) peut ensuite être préparée sur cette base ; aucune promotion STABLE implicite.
