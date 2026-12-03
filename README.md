# Mahal — USB Forge & Diagnostics

Logiciel de Thorinux Systems pour Ubuntu, développé en Python 3 / GTK 3.

**État : développement 2.0.0-rc4-dev2.** Contrôle destructif exhaustif du disque USB entier (en complément de F3). Profil F3 pour le contrôle de l’espace libre d’un volume USB vide ; historique d’intégrité distinct des benchmarks. La recette matérielle RC3 reste à terminer. Consolidation RC3 : contrôles SWAP étendus aux reprises, montages et identités revalidés avant partitionnement/formatage, refus des ISO situées sur un montage de la cible, nouveau contrôle batterie avant APT. Voir `AUDIT_RC3.md` pour les constats et la recette à réaliser. Historique comparatif en lecture seule des benchmarks et des créations, par profil, clé, port et format. Protection batterie : arrêt préventif sous 10 % hors secteur, synchronisation ciblée, démontage normal, conservation des points de reprise. Reprise explicite depuis chaque onglet interrompu, sans proposition automatique au lancement ; une reprise réutilise le même onglet et archive la tentative précédente. Benchmark de 2 000 petits fichiers, latences applicatives et profil prolongé de 3 Gio. Sélection directe des volumes USB, sans recherche du dossier racine. Les annulations volontaires suivent le cycle des onglets terminés ; reprise explicite depuis Nouvelle tâche. Retrait sécurisé automatique après annulation volontaire et propre. Fermeture automatique des onglets terminés, refus de capacité en rouge et gras, tentative de retrait sécurisé après refus de capacité. Suivi individuel et graphique des E/S bloc conservés. Les deux tâches simultanées, priorités et contrôles de la DEV11 restent intégrés. La branche `main` reste réservée aux versions stables après validation.

## Périmètre actuel

- Création de clés USB Windows / SCCM (GPT, partition EFI, FAT32, UEFI x86-64).
- Contrôle de l'ISO, de la structure FAT32 et de `sources/boot.wim`.
- Copie, reprise sans reformatage, vérification SHA-256 des fichiers.
- Journal d'opérations persistant, détection des interruptions, protection mémoire.
- Interface GTK non privilégiée, autorisation administrative via Polkit, service systemd indépendant.

**Attention :** la création efface intégralement le support sélectionné après confirmation. Utiliser uniquement une clé USB de test sauvegardée. Mahal n'est pas encore un graveur universel d'ISO Linux/Windows ; elle refuse les fichiers dépassant la limite FAT32 et ne découpe pas automatiquement les WIM. La vérification des fichiers ne garantit pas l'amorçage réel : celui-ci doit être testé sur la machine cible.

## Diagnostic USB (RC3-dev1)

Le bouton **Diagnostic USB** est indépendant de la création de supports bootables.
Il fonctionne sans ISO, sans sudo et sans ouvrir les périphériques bloc en écriture.

- Disques USB physiques, montés ou non, y compris les ponts USB détectés via sysfs.
- Identité matérielle, capacité annoncée, VID/PID, numéros de série, topologie, contrôleur.
- Vitesse négociée lue dans sysfs et avertissement USB 2.0 ou inférieur ; aucun débit réel déduit.
- Partitions, systèmes de fichiers, options de montage visibles et cache bloc annoncé par le noyau.
- Échantillon des 1000 derniers messages noyau accessibles du démarrage courant ; association indicative.
- Enregistrement automatique du rapport texte, JSON et journal dans `Documents/Mahal`, y compris si le diagnostic échoue. Les rapports peuvent contenir des identifiants matériels et des chemins locaux ; ne pas les publier sans vérification.

Commandes de diagnostic, sans sudo :

```sh
mahal --list-usb
mahal --diagnostic-json /dev/sdX
```

Remplacer `/dev/sdX` par le chemin d'un disque USB affiché par la première commande.
Le diagnostic ne valide ni la capacité physique, ni la fiabilité de la mémoire flash.
Le journal peut être inaccessible selon les droits de l'utilisateur ; l'absence de message n'exclut pas un défaut.

## Mises à jour au démarrage (RC3-dev2)

La première installation de RC3-dev2 est manuelle si la version précédente ne possède pas encore le mécanisme de mise à jour. À chaque lancement ultérieur, une recherche non bloquante est effectuée sur les releases publiques du dépôt `ThorinFutDeChene/Mahal`, sans identifiants GitHub. La reprise et le suivi des tâches en cours restent prioritaires. Lors d’un démarrage sans tâche active, les nouvelles opérations attendent la fin du contrôle initial et la décision de l’utilisateur, sans bloquer GTK.

- **Démarrage (RC3-dev7)** : si aucune version plus récente n’est disponible, ou si GitHub/le réseau est inaccessible, la version installée est utilisable. La recherche initiale a une échéance GTK de 12 secondes ; une réponse tardive est ignorée. Si une mise à jour est trouvée, choisir « Utiliser la version installée » (aucun téléchargement du paquet), ou « Télécharger et installer » (confirmation Polkit, contrôles et APT, puis redémarrage automatique). Aucune nouvelle opération USB n’est ouverte pendant ce choix et l’installation. Une tâche déjà active reste suivie ; l’installation est reportée tant que le verrou ou le service est actif. Une vérification manuelle reste possible après un refus.
- Si l’installation échoue, le statut dpkg est contrôlé : la version précédente reste utilisable si elle est encore installée ; si la version attendue est installée, Mahal redémarre ; un paquet incomplet ou inattendu entraîne la fermeture avec un avertissement, sans démarrer d’opération disque. Les états et rapports sont conservés.
- **STABLE** : uniquement les releases stables. **DEV** : stables et préversions. Une installation DEV sélectionne DEV par défaut ; le choix persiste. Pas de rétrogradation automatique, y compris si l'utilisateur passe en STABLE alors qu'aucune stable plus récente n'est disponible.
- La dernière version admissible est comparée selon les règles de version Debian. Brouillons et releases incomplètes sont écartés. Le contrôle automatique peut aussi être relancé manuellement.
- Une mise à jour disponible est proposée à l'utilisateur si aucune tâche USB n'est active. L'installation exige confirmation puis autorisation Polkit. Les téléchargements privilégiés ne prennent aucun chemin ni URL fournis par l'interface : dépôt fixe, tag validé, redirections HTTPS limitées, contrôle de l'identité de la release, taille, SHA-256, métadonnées Debian.
- L'installation utilise APT, sous le verrou système commun du moteur, et refuse toute opération si un service Mahal est actif ou indéterminé. Elle ne demande pas la suppression d'autres paquets. En cas de succès, Mahal se ferme proprement puis se relance ; les historiques et points de reprise sont conservés.
- Limite : la confiance repose actuellement sur HTTPS et le dépôt GitHub. `SHA256SUMS.txt` est fourni par la même release et ne constitue pas une signature indépendante. La mise en place d'une signature vérifiable et la protection des clés sont nécessaires avant une installation non supervisée. Le flux GTK / Polkit / APT / redémarrage doit encore être testé sur Ubuntu MATE avec une prochaine release.

Pour le contrôle CLI sans installation : `mahal --check-update dev` ou `mahal --check-update stable` (JSON ou erreur ; aucune installation automatique dans ce mode).

## Test des ports USB (RC3-dev3)

Le bouton **Tester les ports USB** ouvre un diagnostic indépendant. Aucune ISO, écriture sur le support, modification de sysfs ni autorisation administrative. Le bouton est désactivé pendant une tâche de création/reprise/vérification dans Mahal.

1. Sélectionner une clé USB 3 connue déjà branchée, ou cliquer sur **Détecter le prochain branchement**, puis brancher la clé sur le port à tester. Les nouveaux périphériques sont détectés sur deux relevés successifs ; en cas d'ambiguïté, choisir manuellement.
2. Lire immédiatement la vitesse négociée et le résultat. **USB 3 confirmé** signifie qu'une liaison SuperSpeed a effectivement été négociée ; un chemin USB 3 peut aussi être indiqué par la topologie noyau, grâce aux ports pairs exposés dans sysfs. Une liaison à 480 Mbit/s ne prouve pas qu'un connecteur est exclusivement USB 2.0. Les ports logiques ne correspondent pas forcément à des connecteurs physiques externes.
3. Facultatif : définir le périphérique comme référence ; les identifiants sont comparés lors des tests suivants, sans présumer une identité physique si le numéro de série manque ou si les identifiants changent.
4. Nommer le connecteur (gauche, droite, façade…), puis **Enregistrer ce port**. L'historique local des 500 dernières observations par machine conserve l'identité du périphérique, la vitesse, le chemin logique et le résultat. Les noms sont choisis par l'utilisateur, pas déduits de la topologie. Les données restent dans `$XDG_DATA_HOME/mahal/usb-ports/` (par défaut `~/.local/share/mahal/usb-ports/`), avec un identifiant de machine haché. Les identifiants matériels restent locaux.
5. Éjecter proprement le support monté dans le gestionnaire de fichiers avant de le déplacer ; ne jamais débrancher un support actif. Tester directement sur l'ordinateur pour distinguer l'effet d'un hub ou d'un câble. Répéter avec le même périphérique sur chaque port.

La vue **Topologie Linux** affiche les ports logiques exposés, y compris les ports inoccupés et les liens `peer` disponibles (voir [documentation Linux](https://www.kernel.org/doc/html/latest/driver-api/usb/power-management.html)). Si ces liens sont absents, Mahal ne déduit pas de capacité maximale physique. Le test ne mesure pas le débit réel de lecture/écriture.

Commande sans sudo : `mahal --usb-ports` (inventaire JSON en lecture seule).

## Benchmark séquentiel (RC3-dev4)

Le bouton **Benchmark USB** permet de mesurer l'écriture puis la lecture d'un fichier temporaire, indépendamment du moteur bootable. Choisir directement un volume USB monté en écriture dans la liste, puis 64 Mio, 256 Mio (défaut), 1 Gio ou 2 Gio. Aucune ISO, aucun formatage, aucune écriture directe sur `/dev/sdX`.

- Sauvegarder impérativement le support avant tout test d'écriture. Une clé contrefaite ou défectueuse peut corrompre ses données existantes même si Mahal utilise seulement l'espace libre. Le test exige une réserve d'au moins 64 Mio en plus de la taille demandée. Il refuse les disques non USB, volumes en lecture seule, montages complexes ou non vérifiables, notamment certains montages FUSE (NTFS-3G, etc.).
- Polkit autorise uniquement la supervision et la prise du verrou commun avec la création, la reprise et la mise à jour. Le worker perd les privilèges root avant de vérifier le disque, la partition, le montage et d'ouvrir le fichier de test. L'interface reste utilisable et l'annulation est coopérative, entre deux E/S ; une E/S bloquée peut retarder l'arrêt.
- Écriture de données aléatoires en blocs de 4 Mio, synchronisation `fsync` tous les 64 Mio et à la fin, indication de libération des pages de cache (`posix_fadvise`, sans vider le cache global). La relecture tente `O_DIRECT` avec tampon aligné, puis recommence en mode tamponné si le système de fichiers refuse explicitement le mode direct. Une erreur matérielle d'E/S n'est pas masquée par un repli. La méthode de lecture et les limites du cache sont indiquées.
- Les débits en Mio/s sont mesurés sur le temps applicatif complet : génération et SHA-256, E/S et synchronisations comprises. Le rapport contient également les temps cumulés des appels d'E/S et des synchronisations. La vitesse USB négociée est distincte du débit mesuré. Les caches internes du support ne sont pas désactivés ; un petit test ne reflète pas forcément les performances soutenues d'une clé.
- Comparaison SHA-256 du contenu écrit et relu. Le fichier exclusif est supprimé à la fin, y compris en cas d'erreur ou d'annulation lorsque possible. En cas d'arrêt brutal, de coupure ou de retrait du support, un fichier caché `.mahal-benchmark-*.tmp` peut rester sur la clé : le vérifier manuellement, aucune suppression automatique d'un ancien fichier.
- Résultats automatiques dans `Documents/Mahal/Rapports` et journal dans `Documents/Mahal/Journaux`, y compris en cas d'échec après démarrage. Ils incluent identité du disque, système de fichiers, options de montage, vitesse USB et méthode de lecture, horodatage, volumes, durées et intégrité. Ces données peuvent être sensibles : ne pas les publier sans contrôle.

Les benchmarks partiels ne certifient pas la capacité physique ni la fiabilité de toute la mémoire. Utiliser le profil F3 décrit ci-dessous pour tester l’espace libre d’un volume vide.

## Rapports et journaux automatiques (RC3-dev5)

Le cahier des charges V2 est documenté dans `CAHIER_DES_CHARGES.md`. Mahal crée le dossier `Mahal` dans le dossier Documents configuré dans Ubuntu, puis ses sous-dossiers `Rapports` (TXT et JSON) et `Journaux` (LOG), complétés depuis la DEV6 par `Benchmarks` et `Historique`. Le bouton **Ouvrir le dossier Mahal** ouvre cet emplacement sans demander de chemin. Les fichiers utilisent la date, l'heure, le type d'opération, le modèle, le nom de l'ISO ou `sans-ISO`, et un identifiant unique. Les noms sont bornés et assainis ; le rapport conserve les informations d'origine.

- Le service de création/reprise exporte ses états et journaux toutes les trois secondes avec les droits de l'utilisateur, même si la fenêtre est fermée ; le journal source reste dans le magasin système protégé. L'interface effectue également un rattrapage au lancement et vérifie périodiquement la dernière tâche. Une interruption détectée sans état final est déclarée interrompue, pas réussie.
- Le diagnostic et les tests de port enregistrent automatiquement leurs résultats ; la cartographie nommée garde sa fonction distincte. Le benchmark journalise ses étapes pendant la lecture/écriture et conserve son résultat, y compris les échecs. Si l'interface ou le système s'arrête brutalement, les rapports utilisateurs non terminaux sont réconciliés au prochain lancement. Un fichier temporaire de benchmark peut subsister après un arrêt brutal, comme avant.
- L'ancien historique système est réexporté lorsque lisible. Les anciens JSON et journaux locaux restent conservés à leurs emplacements historiques, sans suppression ni conversion automatique des anciens diagnostics et benchmarks. Aucun rapport n'est purgé automatiquement.
- Les rapports sont écrits sans root et ne sont jamais utilisés pour autoriser une opération privilégiée. En cas de dossier Documents inaccessible, un avertissement est affiché ; les états et journaux système restent disponibles. Les tests de création et de benchmark refusent un dossier Mahal situé sur le support sélectionné.
- Les exports peuvent contenir des chemins locaux, des identifiants matériels et des noms d'ISO ; ils restent sur l'ordinateur et ne sont pas transmis à GitHub.

## Retrait sécurisé et archivage complémentaire (RC3-dev6)

- La confirmation de création, reprise ou vérification annonce une tentative de mise hors service automatique après réussite. Le service termine d'abord la vérification et les démontages normaux. Le retrait est séparé du résultat de l'intégrité et de l'amorçage. Tant que le retrait n'est pas confirmé, ne pas débrancher le support ; un démontage seul ne vaut pas une confirmation.
- Le service vérifie l'identifiant d'instance `diskseq`, la topologie USB, les montages, les dépendances bloc, le SWAP, le lecteur UDisks2 et les lecteurs associés. Il refuse les périphériques composites ou multi-unités, une identité ambiguë, les montages résiduels et les lecteurs signalés système. La mise hors service utilise `org.freedesktop.UDisks2.Drive.PowerOff` via le bus système. La confirmation nécessite une réponse positive **et** la disparition de l'instance USB et bloc. Une erreur, un retrait prématuré, une absence de prise en charge ou un état indéterminé ne déclenche jamais une confirmation verte. Aucun démontage forcé, aucun arrêt manuel de hub. UDisks2 vérifie l'utilisation du lecteur et demande la synchronisation des caches ; cela ne certifie pas la mémoire flash. Voir [manuel UDisks2](https://storaged.org/doc/udisks2-api/latest/gdbus-org.freedesktop.UDisks2.Drive.html).
- Bouton **Éjecter la clé USB** dans la fenêtre principale et raccourci depuis le benchmark et le test de ports. Sélection explicite du disque et confirmation ; Polkit et verrou commun avant tout démontage normal UDisks2. Le test des ports et le benchmark n'éjectent pas automatiquement le support. Les cas non pris en charge doivent être traités par le gestionnaire de volumes du système ; Mahal ne donne alors aucune autorisation de retrait. Après reconnexion, une nouvelle éjection est nécessaire, même si un ancien rapport indique un succès.
- Le rapport indique la méthode de vérification, dont le démontage normal, `blockdev --flushbufs` sur la partition cible et le remontage en lecture seule. La vérification autonome effectue aussi ce contrôle avant lecture. Le SHA-256 est calculé fichier par fichier avec des lectures tamponnées et des indications `posix_fadvise` best-effort ; pas de vidage du cache global, ni de garantie sur les caches internes USB. Le résultat d'amorçage UEFI reste à tester.
- Les quatre dossiers `Rapports`, `Journaux`, `Benchmarks` et `Historique` sont créés automatiquement. Les nouveaux rapports de benchmark vont dans `Benchmarks`, les autres dans `Rapports`. Un index JSON par opération dans `Historique` référence les rapports et journaux. Les anciens documents restent à leur emplacement ; les index des rapports existants sont complétés lorsqu'ils sont lisibles. Le journal intégré permet de copier le texte affiché dans le presse-papiers. Pas de sélection de destination.
- **Limite de recette :** les tests automatisés simulent les réponses UDisks2, les montages et les retraits. Le bus système réel, GTK, Polkit et le comportement de la clé physique doivent être validés sous Ubuntu MATE. Aucun test de cette version n'a encore effectué une éjection réelle.

## Bilan technique et chronométrage (RC3-dev8)

- Le service indépendant mesure les phases avec `time.monotonic()` : précontrôles, SHA-256 ISO, inventaire, contrôle WinPE, démontage initial, partitionnement, formatage, montage, contrôle de reprise, plan de copie, copie, préparation de vérification, vérification, démontage final, nettoyage et éjection. Les durées de phase sont exclusives et incluent les pauses et attentes. Les appels `fdatasync` et `sync -f` sont chronométrés séparément comme sous-ensemble de la copie ; synchronisation finale identifiée. Aucun double comptage. Le temps hors synchronisations n'est pas un temps d'E/S pur. Les vidanges implicites du noyau lors du démontage sont dans la durée du démontage ou de préparation de vérification.
- Compteurs d'octets acceptés en écriture (y compris les fichiers partiels, non preuve de persistance), fichiers intégralement copiés, conservés après contrôle SHA-256, vérifiés et volume logique conforme. Les lectures source et cible pendant la vérification finale sont comptées séparément. Les anomalies observées sont partielles lorsque le moteur s'arrête au premier défaut ; aucun changement de politique de copie ou de sécurité. Le débit logique de copie utilise la durée de la phase de copie avec ses synchronisations ; le débit logique de vérification utilise le volume conforme compté une seule fois, pas la somme des lectures source/cible. Ce ne sont pas des débits physiques USB.
- Identification du support au lancement via lsblk/sysfs, SHA-256 et taille ISO, inventaire, noyau, BIOS si accessible, système de fichiers, vitesse négociée et avertissement de liaison lente. Les données manquantes sont indiquées comme indisponibles. L'intégrité, le démontage, l'éjection et l'amorçage restent distincts.
- **Bilan de la tâche** : fenêtre consultable et copiable, résumé automatique à la fin de la tâche. Rapports TXT/JSON mis à jour avec les mesures et journal source séparé, sans choix de destination. Les tentatives précédentes liées par la reprise sont cumulées séparément, hors intervalle entre tentatives ; couverture partielle signalée pour les anciennes tâches ou mesures non terminées. Une tâche interrompue brutalement ne conserve que le dernier état persisté ; les anciens rapports sans mesures ne sont pas recalculés artificiellement.
- Les graphiques en temps réel sont réservés au lot suivant. Aucun changement de paramètres noyau, de cache global ou de SWAP.

## Surveillance bloc, noyau et capacité (RC3-dev9)

- Avant toute écriture sur le support, le moteur monte l'ISO en lecture seule et recense ses fichiers : capacité annoncée, taille ISO, volume logique exact, estimation prudente des structures FAT/GPT et de l'arrondi d'allocation. La marge établie (64 Kio par entrée, au moins 64 Mio de structures) est conservée et renforcée pour les grandes capacités. L'insuffisance estimée arrête la tâche avant démontage USB, partitionnement et formatage. Le résultat est enregistré dans le bilan. L'espace réel est revérifié après formatage et avant copie ; l'estimation peut refuser un support presque plein qui aurait éventuellement suffi, et ne constitue pas un contrôle de capacité physique F3.
- Le worker indépendant de la fenêtre relève environ chaque seconde le fichier `stat` du disque entier dans sysfs. L'identité (chemin sysfs, major:minor, taille et `diskseq`) est contrôlée avant et après lecture. Sans `diskseq` fiable, compteur valide ou identité confirmée, les mesures sont indisponibles, jamais des zéros artificiels. Après une coupure ou une remise à zéro, aucun delta n'est calculé à travers la discontinuité.
- Débits de lecture/écriture au niveau bloc, requêtes/s, latences moyennes calculées à partir des temps cumulés, occupation estimée, profondeur moyenne, volumes cumulés, moyennes et maxima échantillonnés. Les intervalles chevauchant deux phases sont isolés, les pauses et synchronisations identifiées lorsqu'observées. Les mesures couvrent les E/S du disque entier, y compris d'autres processus, et ne prouvent pas la persistance dans la flash. Les unités des secteurs sont de 512 octets ([documentation Linux](https://docs.kernel.org/6.2/block/stat.html)).
- Vitesse négociée lue dans sysfs, avertissement de liaison USB 2 ou inférieure (sans déduction abusive sur la capacité du connecteur). En copie ou vérification, un intervalle sans E/S achevées prolongé d'au moins 15 secondes déclenche une indication informative, jamais un arrêt automatique. Calcul, cache, requête en vol et attentes restent possibles.
- Suivi `journalctl -k -b` depuis le début de la tâche ; les événements pertinents sont filtrés selon le nom bloc, le port USB, l'adresse SCSI ou le contrôleur partagé xHCI. L'association est indicative et la couverture non garantie, en particulier après perte d'identité ; la phase de réception est indiquée. Une déconnexion pendant l'éjection peut être normale. Aucun message filtré ne certifie l'absence de défaut.
- Les relevés et événements sont conservés dans le journal système de tâche (`io-samples.jsonl` et `io-summary.json`) puis exportés sans privilèges dans `Documents/Mahal/Journaux/*_io.jsonl`, avec résumé TXT/JSON et lien dans l'historique. Le collecteur survit à la fermeture de l'interface tant que le service fonctionne. Un arrêt brutal laisse les derniers relevés persistés, sans reconstitution fictive ; aucune destination à choisir. Une panne de la télémétrie ne transforme pas à elle seule une création valide en échec.
- Aucun formatage ou test supplémentaire n'est lancé par la surveillance. Aucun réglage natif du noyau, vidage global du cache ou changement de SWAP. Les courbes et l'ergonomie avancée restent le prochain chantier. Les essais sur support physique restent nécessaires.

## Nettoyage ciblé de fin de tâche (RC3-dev10)

- Le service contrôle les montages `iso` et `usb` de son propre répertoire de tâche avec `/proc/self/mountinfo`, refuse les montages imbriqués ou superposés, utilise uniquement le démontage normal et retire les répertoires devenus vides. Aucun effacement récursif d'un point de montage.
- Avant et après le montage ISO, une observation de l'identité de son fichier (inode et périphérique) et du loop associé est persistée dans `resources.json`. Après démontage, le service attend brièvement la libération normale du loop par le noyau. Aucun `losetup -d` forcé : les associations préexistantes, partagées ou ambiguës sont préservées ; une libération non confirmée est signalée. Le suivi est aussi utilisable lors du nettoyage manuel d'une tâche arrêtée.
- Après arrêt confirmé du collecteur E/S, les seuls résidus supprimables sont les fichiers atomiques `.state-*` et `.io-*` conformes du répertoire système protégé de la tâche. Aucune suppression de l'ISO, de fichiers de la clé, des checkpoints, des journaux, de l'historique ou des fichiers inconnus. Les liens symboliques et fichiers non conformes sont conservés avec avertissement. Les résidus d'un collecteur non arrêté sont conservés.
- Le bilan TXT/JSON contient le résultat du nettoyage, des démontages, de l'observation du loop et de l'arrêt de la surveillance. L'intégrité, le retrait sécurisé et le nettoyage sont des résultats distincts. Aucune libération totale de la RAM n'est promise : les indications `posix_fadvise` restent indicatives et le noyau gère son cache. Aucun `drop_caches` global ni `swapoff`.
## Créations simultanées et ordonnanceur (RC3-dev11)

- Deux créations/reprises/vérifications simultanées au maximum dans une même session utilisateur. Les boutons Créer, Reprendre et Vérifier ouvrent une nouvelle tâche ; un onglet individuel présente ses barres, son état et son retrait. Les commandes de suivi s'appliquent uniquement à l'onglet sélectionné (identifiant explicite pour les actions privilégiées). L'interface retrouve les tâches actives et les tâches nécessitant une reprise ou un nettoyage ; voir la politique d'onglets DEV13.
- Registre de réservations atomique protégé dans `/var/lib/thorinux-cle-usb-v2/active-tasks.json`, contrôle de l'instance noyau et de l'identité, refus des disques et périphériques physiques en conflit, refus si service historique actif ou état inconnu. Pour le parallélisme, les ISO et le dossier Documents doivent être sur un stockage bloc local non USB vérifiable. Aucun détachement forcé des loops partagés. Une même ISO locale peut être utilisée par deux tâches.
- Les mises à jour, benchmarks et éjections manuelles restent exclusifs jusqu'à l'arrêt des tâches. Chaque création réussie tente toutefois son propre retrait sécurisé, indépendamment de l'autre. Ne pas rétrograder le paquet pendant une tâche.
- L'ordonnanceur repose sur la RAM disponible et PSI, avec seuils de pause/reprise et acquittement de la synchronisation avant transfert de priorité. En pression limitée, la tâche marquée Prioritaire ou la plus ancienne admissible continue après pause sûre de l'autre. En pression critique, toutes sont protégées ; après 120 s de pression critique persistante, arrêt propre et reprise possible selon le checkpoint. Retour au parallélisme après stabilisation 6 s. Les pauses manuelles ne sont pas levées par l'ordonnanceur.
- Les seuils initiaux sont 512/768 Mio pour la protection critique, 1,5/2 Gio pour le parallélisme, PSI full avg10 3 %/10 % pour limitation/critique ; retour PSI <= 1 % pour le parallélisme. Le SWAP est affiché et les mesures cgroups disponibles sont relevées lors des pauses, mais ne pilotent pas encore une allocation adaptative par service. MemoryHigh reste une limite souple individuelle. Une pause ne garantit pas la libération de la mémoire. Pas de modification globale du cache ou du SWAP.
- Les décisions de pause/reprise et les temps de pause par motif sont archivés. Une pause en copie synchronise les écritures, et le partitionnement, le formatage et la finalisation ne sont pas suspendus arbitrairement. Les actions manuelles de pause restent limitées aux phases de copie et vérification. La reprise après interruption reste explicite, sans reformatage, avec revalidation des données.
- Première implémentation à éprouver : aucun test matériel, systemd réel ou GTK n'a été exécuté dans le conteneur. Le plafond paramétrable, l'éjection manuelle parallèle, la politique anti-famine avancée et l'aide contextuelle circulaire ⓘ (RC5, priorité 2) restent à développer. Tester uniquement sur deux clés sauvegardées.

## Progression individuelle et graphiques (RC3-dev12)

- Dans chaque onglet : phase active, temps observé et temps de pause, volumes et fichiers traités/attendus, débit logique récent et moyen hors pauses lorsque calculables. Les compteurs de reprise séparent le contrôle SHA-256 des fichiers déjà présents et leur recopie ; en vérification, le volume lu inclut l'ISO et la clé. Le rapport technique conserve les compteurs exacts en octets.
- Estimation du temps restant pour la phase de lecture ou de copie uniquement (pas pour toute la tâche) : moyenne exponentielle des intervalles monotones hors pauses, après deux intervalles positifs. Réinitialisation sur pause, changement de phase ou de total, progression nulle, rupture de mesure. Instantané et estimation indisponibles si les données sont anciennes (plus de 8 s), en pause ou en synchronisation. Les phases non quantifiables n'ont pas d'ETA ; la durée affichée est celle du dernier état persisté, pas un chronomètre inventé.
- Le bouton **Graphique des débits USB** ouvre une fenêtre non modale liée à l'identifiant de la tâche. Lecture (bleu continu), écriture (orange discontinu) en Mo/s décimaux au niveau bloc, selon le temps monotone du collecteur. Fenêtre glissante des 5 dernières minutes observées, rafraîchie environ chaque seconde. Lecture bornée au dernier Mio de JSONL, pas de courbe entre les relevés indisponibles ni au travers d'un intervalle > 4 s. Les anciennes tâches sans mesures ne reçoivent aucune valeur artificielle. Les journaux complets restent archivés automatiquement ; le graphique n'écrit rien sur la clé.
- Aucun changement des algorithmes de copie, du formatage, de l'éjection ou des seuils de l'ordonnanceur. L'interface requiert les liaisons Cairo de GTK (`python3-gi-cairo`). La recette GTK et les mesures sur matériel réel restent obligatoires.

## Cycle de vie des onglets et refus de capacité (RC3-dev13)

- Un refus de capacité avant partitionnement / formatage conserve le contenu préexistant (pas de formatage ni de copie par Mahal). Les contrôles après formatage et avant copie/reprise distinguent l'espace libre réellement disponible ; le rapport n'affirme pas que la clé est intacte si le formatage a déjà eu lieu. Le bandeau rouge et gras indique le manque de capacité, le disponible et le requis en Gio.
- Après un refus explicite de capacité, le service de la clé concernée nettoie ses montages, puis tente lui-même le retrait sécurisé UDisks2, même si une autre tâche est active. Les volumes de la session sont démontés normalement ; identité de la clé, topologie, SWAP, dépendances, absence de remontage, réponse PowerOff et disparition du périphérique restent vérifiés. Un marqueur d’annulation concurrent avec le refus de capacité ou un démontage incomplet empêche cette tentative spécifique ; une annulation volontaire acquittée dispose de sa propre finalisation depuis la DEV14. Les autres erreurs (SHA-256, E/S, ENOSPC non qualifié) ne déclenchent pas cette éjection automatique. L'échec de création demeure un échec même si l'éjection réussit.
- En cours de session, les onglets terminaux se ferment après au moins six secondes d'absence logique observée du support. Une tâche active, un service indéterminé ou un montage résiduel n'est jamais masqué par ce mécanisme. UDisks peut faire disparaître logiquement le disque avant son retrait physique : le bandeau des deux derniers onglets fermés conserve le résultat et l'autorisation de retrait, si elle reste valable. Une disparition seule ne vaut pas éjection confirmée. Un inventaire incomplet ou ambigu conserve l'onglet. Les graphiques associés se ferment avec l'onglet.
- Au démarrage, seuls les onglets actifs et les tâches nécessitant réellement une reprise ou un nettoyage sont restaurés. Une tâche interrompue ou échouée récupérable dont la clé est absente au démarrage reste accessible. Depuis DEV15, les annulations volontaires suivent les tâches terminées, sauf nettoyage de montage nécessaire. Les résultats historiques (y compris les refus de capacité) restent consultables dans Documents/Mahal sans encombrer les onglets. Aucune suppression de rapport, journal, historique ou checkpoint. Les tâches antérieures ne sont pas rééjectées automatiquement.
- Les mises à jour et l'éjection manuelle restent exclusives. En cas d'échec de l'éjection automatique, attendre la fin des autres tâches avant une tentative manuelle. Aucune modification du moteur de copie, du dimensionnement ou de l'ordonnanceur. Recette réelle requise sur une clé de capacité insuffisante et une seconde clé en traitement.

## Annulation propre et retrait sécurisé (RC3-dev14)

- Le bouton « Annuler proprement » demande un arrêt coopératif de la tâche sélectionnée ; les fichiers ouverts sont fermés, le processus de vérification WinPE est arrêté si nécessaire, les éventuelles écritures du montage de Mahal sont synchronisées de manière ciblée, puis les montages de la tâche sont démontés normalement. Les rapports et éventuels checkpoints sont conservés.
- Après cette finalisation, le service tente automatiquement le retrait de cette seule clé via les contrôles UDisks2 existants, y compris si une autre clé est en création. Un volume utilisateur initialement monté peut être démonté normalement si son identité et ses dépendances sont validées. Aucun démontage forcé. L'autorisation de retrait n'est affichée qu'après la réponse positive de PowerOff et la disparition vérifiée de la cible. Le statut de création reste annulé, jamais réussi du seul fait de l'éjection.
- Une erreur de synchronisation ou de démontage, une interruption externe ou une erreur générique bloque cette éjection automatique. Si UDisks2 refuse, le retrait reste non confirmé : consulter le rapport, résoudre la cause et réessayer manuellement après les autres tâches. Une annulation reçue après une création déjà terminée et vérifiée ne fait pas perdre l'éjection normale de cette création.
- Le bilan distingue la synchronisation d'annulation et le résultat du retrait. Le bandeau existant conserve l'information de retrait lors de la fermeture de l'onglet. Une reconnexion invalide l'autorisation précédente. Les tâches récupérables et leurs journaux restent accessibles. Aucun changement de formatage, de stratégie de reprise ou de seuil mémoire. Recette réelle requise sur des supports sauvegardés.

## Cycle des onglets annulés (RC3-dev15)

- Une annulation terminée n'est plus restaurée au lancement, même si un point de reprise existe. Pendant la session, l'onglet se ferme après six secondes d'absence logique confirmée du support ; le bandeau de résultat reste visible. Une absence ambiguë, un service actif ou indéterminé, ou des montages nécessitant un nettoyage empêchent la fermeture automatique. La fermeture d'un onglet n'autorise jamais à elle seule le retrait.
- Depuis **+ Nouvelle tâche**, **Reprendre une annulation** permet de choisir une tâche annulée avec checkpoint exploitable, y compris au-delà des vingt dernières tâches. Rebrancher la clé puis sélectionner explicitement le checkpoint. Le moteur privilégié existant revalide le service arrêté, le support, les UUID et l'ISO ; aucun formatage automatique. Aucune suppression des journaux, rapports ou fichiers de reprise. Aucun changement de la finalisation ou du moteur d'éjection de DEV14.

## Sélection directe des volumes USB (RC3-dev16)

- Pour Créer, Reprendre, Vérifier et Benchmark USB, une liste actualisable affiche modèle, numéro de série, périphérique bloc, capacité du volume et du disque, étiquette, système de fichiers et montage. Aucun dossier racine à chercher. Les supports non USB, en lecture seule, avec montage système ou hors session, identifiants insuffisants ou réservés par Mahal ne sont pas proposés.
- Créer accepte les volumes USB montés ou non, ainsi que les disques USB sans partition. **La création efface toujours le disque entier**, même si une partition est sélectionnée ; confirmation explicite, contrôle ISO et capacité inchangés. Reprendre et Vérifier acceptent la partition EFI FAT32 existante montée ou non ; les contrôles du moteur (dont secteur d’amorçage FAT32 et étiquette) restent obligatoires.
- Benchmark propose uniquement les volumes montés dans la session, accessibles en écriture et correspondant à un périphérique bloc vérifiable. Monter un volume non monté dans Disques puis actualiser la liste ; Mahal ne monte pas automatiquement les volumes pour le benchmark. Le worker non privilégié conserve ses vérifications de montage et de l'identité avant toute écriture.
- Le choix retient l’identité du disque (y compris diskseq) et de la partition (chemin, major/minor, taille, UUID, PARTUUID et attributs de volume). Nouvelle validation après le choix de l’ISO, lors du lancement privilégié et avant partitionnement. Un changement impose une nouvelle sélection. La sélection seule ne monte, ne démonte, n’éjecte et ne formate rien. Les anciens checkpoints et la syntaxe CLI de lancement restent compatibles.

## Petits fichiers, latences et test prolongé (RC3-dev17)

Le bouton **Benchmark USB** conserve les profils séquentiels existants et ajoute deux profils distincts :

- **2 000 petits fichiers** : 500 fichiers de chacune des tailles 4, 16, 64 et 256 Kio (166,015625 Mio au total), données aléatoires, création exclusive dans un nouveau dossier temporaire, fsync individuel et SHA-256 de chaque fichier. Contrôle d'espace libre avec arrondi estimé par allocation, métadonnées et réserve. Mesure des débits applicatifs et fichiers/s, latence création/écriture/fsync, fsync seul et lecture/vérification (moyenne, P50, P95, P99, maximum, nombre d'échantillons). Les latences excluent la génération des données et les contrôles du montage ; la durée totale du profil les inclut. Ne pas assimiler ces valeurs à des latences physiques de la mémoire flash. Synchronisation des répertoires lorsque prise en charge ; sinon mention explicite.
- **3 Gio prolongé** : même méthode séquentielle que les profils existants, écriture aléatoire synchronisée, relecture SHA-256, lecture directe si possible. Ce n'est pas un test de toute la capacité et ne garantit pas les performances sur une durée arbitraire.

La méthode de lecture et les nombres de fichiers directs/tamponnés sont archivés. Une erreur E/S n'est pas masquée par un repli. Aucun montage automatique, aucune écriture privilégiée ni formatage. Les benchmarks restent exclusifs vis-à-vis des tâches USB Mahal. Après succès, erreur ou annulation, le nettoyage du profil petits fichiers ne supprime que les fichiers identifiés comme créés par ce test ; jamais de suppression récursive. En cas de remplacement de fichier, montage modifié, coupure ou contenu inattendu, le nettoyage peut être refusé : vérifier manuellement le dossier `.mahal-benchmark-*.dir` après contrôle de la clé. Aucun ancien fichier ou dossier n'est purgé automatiquement.

Les rapports, journaux et index sont enregistrés automatiquement dans `Documents/Mahal` ; profil, version Mahal, USB, partition, tailles, intégrité, erreurs et mesures sont distincts des créations réelles. Préserver les données de l'utilisateur et sauvegarder le support : l'utilisation de l'espace libre ne protège pas contre les supports frauduleux ou défectueux.

## Reprise individuelle après interruption (RC3-dev18)

- Au lancement, restaurer les services actifs et les tâches interrompues dans leurs onglets respectifs. Aucun dialogue de reprise automatique ni relance implicite, même après une fermeture anormale. Une interruption sans checkpoint sûr reste visible avec un message explicite ; le bouton de reprise est désactivé. Les mises à jour gardent leur fonctionnement habituel.
- Sélectionner l'onglet concerné, cliquer sur **Reprendre cette tâche**, puis confirmer la reprise sans formatage. Chaque nouvelle tentative conserve son identifiant de service, ses checkpoints, son journal et son rapport. L'interface réutilise le widget de l'onglet et actualise l'identifiant ciblé par toutes les commandes ; l'estimateur est réinitialisé et l'ancien graphique se ferme. Les autres onglets ne sont pas modifiés.
- Les tentatives précédentes sont regroupées uniquement à partir des liens explicites `previous_job` des enregistrements privilégiés, si le successeur possède un checkpoint exploitable ou a réussi. Ne jamais associer deux tâches indépendantes sur le modèle, le chemin du disque ou le nom de l'ISO. En cas de liens ambigus ou cycliques, conserver les onglets ; conserver également les anciens services actifs/indéterminés et les montages restant à nettoyer. Les anciennes annulations déjà reprises ne sont plus proposées dans le sélecteur d'annulations. Aucun effacement de données historiques, aucune modification du moteur de reprise ou de ses contrôles d'identité.
- Recette : deux supports sauvegardés, deux créations interrompues, redémarrage sans dialogue de reprise ; reprendre chaque tâche explicitement, dans son onglet, et vérifier que les rapports de toutes les tentatives sont conservés. Répéter une interruption et vérifier que seule la tentative courante reste affichée. Tester également une reprise refusée, un checkpoint absent, une annulation, un ancien montage résiduel et la fermeture du graphique de la tentative précédente. Les tests unitaires ne remplacent pas cette recette GTK/USB.

## Protection batterie (RC3-dev19)

- Sous secteur détecté, le niveau de batterie ne bloque pas la création. Sur batterie, une charge strictement inférieure à 10 % bloque les nouveaux traitements et déclenche un arrêt coopératif de chaque création, reprise ou vérification, même en pause ou interface fermée. Les lectures proviennent de `/sys/class/power_supply` ; agrégation par énergie, à défaut charge, ou niveau déclaré le plus faible des batteries système détectées. Les mesures inconnues ne sont pas assimilées à zéro. Commande de contrôle sans sudo : `mahal --power-status`.
- Chaque service contrôle l'alimentation à ses points de contrôle, avec un intervalle de lecture nominal d'une seconde. Une E/S bloquante ou une phase critique peut retarder l'arrêt. Avant partitionnement, vérifier immédiatement le seuil ; si la préparation GPT/FAT32 a déjà commencé, finir la préparation et la synchronisation de la partition et du disque identifié avant d'enregistrer le checkpoint et de traiter l'arrêt. Ne jamais reformater automatiquement une clé lors d'une reprise.
- L'arrêt batterie est un état interrompu, distinct d'une annulation volontaire. Synchroniser les écritures du montage validé lorsque nécessaire, démonter normalement, préserver le checkpoint et les fichiers partiels, tracer la cause et le résultat dans le journal et le bilan. Laisser le support branché pour la reprise ; aucune autorisation de retrait sans éjection confirmée. Un échec de synchronisation ou démontage n'est pas annoncé comme propre. L'onglet reste disponible, même sans clé connectée ; après retour du secteur ou batterie redevenue suffisante, reprendre explicitement depuis l'onglet. Sans checkpoint sûr (par exemple arrêt avant la préparation), aucun formatage automatique ; relancer manuellement la préparation avec la confirmation habituelle. Les benchmarks s'interrompent avec leur nettoyage ciblé et doivent être relancés. Pas de nouvelle installation APT en dessous du seuil sur batterie ; ne pas interrompre APT en cours.
- Mahal ne change pas les réglages d'énergie du système et ne demande pas l'extinction du PC. Une batterie défaillante, une mesure indisponible ou une coupure immédiate peut empêcher la finalisation. Les services lancés avant l'installation de la DEV19 utilisent leur ancienne version figée. Recette sur secteur/batterie et deux supports sauvegardés nécessaire ; ne pas provoquer de coupure réelle en pleine écriture sur un support important.

## Comparatif des performances (RC3-dev20)

Le bouton **Comparatif des performances** ouvre les archives locales, sans sudo, sans lancer un nouveau benchmark et sans demander de destination. Lecture en arrière-plan des rapports JSON de `Documents/Mahal/Rapports` et `Documents/Mahal/Benchmarks` (dossier Documents XDG), et des anciens benchmarks dans `$XDG_DATA_HOME/mahal/benchmarks`. Les rapports originaux sont conservés sans modification. Les doublons exacts sont ignorés ; des rapports contradictoires pour un même identifiant sont signalés et exclus. Les fichiers illisibles sont signalés ; limite de 32 Mio par JSON et 20 000 fichiers par consultation.

- Filtrer le tableau par type de test, rechercher un modèle, numéro de série, port logique, format, ISO, méthode ou version. Cliquer sur les en-têtes pour trier (débits numériques). Sélectionner une mesure pour consulter les détails, copier le texte, et afficher les barres comparatives des mesures compatibles dans le filtre (20 mesures maximum affichées, référence incluse). Une actualisation manuelle recharge les archives.
- Les benchmarks séquentiels, prolongés et petits fichiers sont distincts. Pour les petits fichiers, les détails comprennent fichiers/s et moyenne, P50, P95, P99, maximum des latences enregistrées. Les créations et vérifications logiques ne sont jamais comparées aux benchmarks ; pour les créations, les mesures bloc et leur couverture restent des indicateurs distincts dans le détail. Les reprises restent consultables mais non classées, car les fichiers réellement recopiés peuvent différer même pour une ISO identique.
- Le graphique sélectionne uniquement les mesures réussies, intègres et de protocole compatible : même version de Mahal, profil/taille/méthode et politique de synchronisation/cache, noyau et machine lorsque connus ; même SHA-256 ISO pour une création/vérification. Les lectures directes et tamponnées ne sont pas mélangées ; les lectures mixtes, données incomplètes ou version inconnue sont visibles mais non classées. Un ancien rapport sans identifiant de machine reste marqué comme tel. Aucun débit n’est inventé : `—` signifie indisponible, pas zéro. Les comparaisons restent observationnelles, notamment du fait des charges concurrentes, différences de montage et caches. Le port est un chemin logique Linux, pas un nom physique déduit.
- Les nouvelles mesures enregistrent le noyau et, si disponible, une empreinte pseudonyme locale de la machine. Aucun envoi réseau, aucune modification des rapports anciens. Les débits sont homogénéisés en Mio/s (1 Mio = 2^20 octets) ; le débit de vérification logique n’est pas le débit physique USB.
- `mahal --comparison-json` donne le même inventaire normalisé et les erreurs en JSON, en utilisateur non privilégié. Les rapports restent la source de référence.

## Intégrité F3 — espace libre (RC4-dev1)

Le bouton **Benchmark USB / Intégrité F3** ouvre le sélecteur de volume existant. Sélectionner **F3 — capacité de l’espace libre (volume vide uniquement)**, puis confirmer le test. Le paquet Debian dépend de `f3`, installé par APT depuis les dépôts Ubuntu (composant universe si nécessaire). Mahal n'installe pas de binaire tiers depuis une URL externe.

**Avertissement : utiliser exclusivement une clé de recette vide et sauvegardée.** Une clé frauduleuse ou défaillante peut corrompre l’ensemble de son contenu, y compris les métadonnées. Le profil refuse toute entrée existante, y compris les fichiers cachés, ainsi que les disques multi-partitions, plusieurs montages, les identités non vérifiables, le SWAP, les périphériques USB composites/multi-unités et les montages complexes ou non accessibles. Aucun formatage ni changement de partition n'est réalisé par F3. Le volume doit être monté en écriture et présenter au moins 64 Mio libres. Ne pas utiliser simultanément le support depuis une autre application ; le verrou est propre à Mahal.

- Le superviseur réutilise le verrou système exclusif des benchmarks (aucune création, autre benchmark ou mise à jour simultanée). Les commandes `/usr/bin/f3write` et `/usr/bin/f3read` sont exécutées avec les droits de l'utilisateur, dans un répertoire neuf `.mahal-f3-<id>` sur le volume épinglé par descripteur. Le verrou est transmis au processus enfant. Pas de shell, `f3probe`, `f3fix` ni accès brut au disque.
- F3 remplit l'espace libre initial avec des fichiers `N.h2w`. Mahal contrôle la série de fichiers, les octets écrits, le volume libre résiduel, la couverture (au moins 99 % et marge d'allocation de 16 Mio maximum sauf granularité supérieure), synchronise les fichiers et dossiers et demande une libération ciblée des pages de cache. F3 relit ensuite les fichiers ; la lecture n'est pas déclarée O_DIRECT. Aucun vidage global du cache ni débranchement/rebranchement forcé. Une mesure incomplète ne vaut pas validation.
- Le bilan F3 contient les compteurs exacts de secteurs de 512 octets (conformes, perdus, corrompus, modifiés et écrasés), contrôlés entre eux et contre les tailles des fichiers. Un code de sortie nul seul ne suffit pas. Verdicts : aucune anomalie détectée sur l'espace testé, pertes de données détectées, non concluant. La présence de pertes peut indiquer une contrefaçon ou une défaillance ; elle ne permet pas à elle seule de déterminer la cause ou la capacité matérielle réelle. Le rapport indique la couverture, la taille annoncée du disque et du volume, les limites de la méthode et les extraits finaux de sortie F3 (128 Kio maximum par commande).
- En cas de résultat conforme, suppression des seuls fichiers de la série inventoriée et du dossier créé pour ce test, après revalidation. Pas de suppression récursive. En cas d'échec ou d'arrêt, les fichiers de test sont conservés pour diagnostic ; une annulation demande la fin du processus F3 puis une synchronisation ciblée si l'identité est encore vérifiable. Les fichiers conservés ne sont pas automatiquement supprimés lors du prochain test. La protection batterie s'applique ; aucune reprise automatique de F3. Une E/S bloquée ou une coupure brutale peut empêcher la finalisation. Utiliser le bouton d'éjection de Mahal après le test, jamais retirer le support pendant les E/S.
- Rapports TXT/JSON dans `Documents/Mahal/Rapports`, journal en cours dans `Journaux`, index dans `Historique`. Le type **Intégrité F3** est consultable dans le comparatif, mais n'entre pas dans un classement des débits. Aucun choix de destination.
- Limites : test de l'espace libre du système de fichiers, pas du disque entier ; ni garantie de la fiabilité à long terme, ni preuve absolue de capacité physique. Pas de réinitialisation des caches internes du support entre les passes. Le contrôle intégral sur périphérique bloc et la validation par reconnexion constituent un chantier distinct. Voir la documentation F3 : https://fight-flash-fraud.readthedocs.io/en/latest/usage.html.

Recette physique : volume dédié vide, sur secteur, puis résultat conforme et archivage ; vérifier refus d'un volume occupé, annulation et retrait sécurisé, et comparer avec un support de test connu défectueux si disponible. Les tests intégrés utilisent des fichiers temporaires et des sorties F3 simulées, avec un test de lancement d'un faux exécutable ; ils ne prouvent pas le fonctionnement de F3 réel sur USB.

## Installation sur Ubuntu MATE

Télécharger le paquet et `SHA256SUMS.txt` depuis la publication GitHub, vérifier les empreintes des fichiers téléchargés puis :

```sh
sha256sum --check SHA256SUMS.txt
sudo apt install ./mahal_2.0.0-rc4-dev2_all.deb
mahal --version
mahal --self-test
```

Lancer ensuite **Mahal** depuis le menu des applications ou avec `mahal` (sans sudo). Systemd et le contrôleur mémoire cgroups v2 sont requis. Les droits administrateur ne sont demandés que pour les opérations de service.

## Construction depuis le code

```sh
bash build.sh
```

La construction exécute les 402 tests unitaires sur fichiers temporaires et simulations (193 moteur, superviseurs, retrait, mesures, capacité, nettoyage, parallélisme et cycle des onglets, 15 diagnostic, 27 mise à jour et parcours de démarrage, 17 ports USB, 37 benchmark, 22 rapports, 16 surveillance bloc/noyau, 16 progression et graphiques, 25 comparatif, 18 F3, 16 intégrité bloc) avant de générer le paquet dans `dist/`. Aucun disque USB n'est utilisé par ces tests. Le paquet est indépendant de l'architecture CPU, mais le média produit est destiné au démarrage UEFI x86-64.

## Implantation

- `/opt/mahal/mahal.py` : code installé, appartenant à root.
- `/opt/mahal/usb_diagnostics.py` : module de diagnostic en lecture seule.
- `/opt/mahal/usb_ports.py` : test rapide et cartographie des ports.
- `/opt/mahal/f3_integrity.py` : contrôle F3 de l’espace libre.
- `/opt/mahal/usb_benchmark.py` : benchmarks séquentiel, petits fichiers et prolongé.
- `/opt/mahal/io_monitor.py` : surveillance bloc/noyau, copiée dans le snapshot protégé de chaque nouvelle tâche.
- `/opt/mahal/reports.py` : export automatique des rapports et journaux sans privilèges.
- `/opt/mahal/progress_view.py` : estimation par phase et graphique en lecture seule.
- `/opt/mahal/comparison.py` : historique comparatif local des performances, en lecture seule.
- `/opt/mahal/updates.py` : vérification et installation des publications GitHub.
- `$XDG_CONFIG_HOME/mahal/updates.json` (par défaut `~/.config/mahal/updates.json`) : canal de mises à jour.
- `/usr/bin/mahal` : lanceur.
- `/usr/share/applications/mahal.desktop` : menu.
- `/usr/share/icons/hicolor/scalable/apps/mahal.svg` : icône provisoire.
- `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`) : état de l'interface et index des rapports. Le verrou historique est également pris si nécessaire ; les anciens fichiers sont conservés.
- `/var/lib/thorinux-cle-usb-v2` : magasin privilégié historique (points de reprise, journaux de service, verrou global). Conservé volontairement pour rester compatible avec les tâches antérieures. Le programme conserve ces données lors d'une mise à jour ou d'une désinstallation.

## Validation et feuille de route

Les tests unitaires intégrés ne constituent pas une validation matérielle ou un audit de sécurité. Avant de promouvoir en stable : installer sur Ubuntu MATE, valider Polkit, tester création/reprise après arrêt/redémarrage sur une clé USB dédiée et confirmer l'amorçage UEFI. Tester aussi le diagnostic sur des ports USB 2 et USB 3, des supports montés et non montés, et un journal inaccessible. Le benchmark séquentiel doit être validé sur des supports physiques (lecture directe, repli tamponné, verrou Polkit, annulation et retrait). Les créations simultanées et les graphiques par tâche restent à valider sur deux supports réels. Le contrôle F3 de l’espace libre est inclus ; sa recette matérielle, le test bloc intégral et l’écran d’accueil restent à réaliser. L’historique comparatif nécessite une recette graphique et une vérification sur les véritables archives de la session. Le nouveau profil petits fichiers et le test de 3 Gio nécessitent aussi une recette matérielle. La mise à jour doit encore être validée en conditions réelles (GTK, Polkit, APT et redémarrage).

## Licence

GNU GPL version 3 uniquement (`GPL-3.0-only`). Voir `LICENSE`.

## Contrôle intégral du disque (RC4-dev2)

**DANGER : ce test détruit les données et les partitions de toute la clé.**
Utilisez une clé de recette sauvegardée. Démontez toutes ses partitions dans Disques, sans éjecter le périphérique. Le bouton « Intégrité disque entier (effacer) » liste uniquement les disques USB entiers, démontés, à identité stable et sans dépendances actives ; la confirmation exige de saisir `EFFACER` puis une autorisation Polkit. Les disques système, complexes, multi-unités, en lecture seule ou non vérifiables sont refusés. Les dossiers Documents, état et domicile doivent être sur un stockage local non USB vérifiable. Aucun démontage forcé.

Le superviseur utilise le verrou système existant, contrôle l'alimentation, puis ouvre la cible en `O_RDWR|O_EXCL|O_DIRECT|O_NOFOLLOW`. Le numéro majeur/mineur, `BLKGETDISKSEQ`, la taille, la géométrie et les montages sont vérifiés avant et après l'ouverture. Le worker reçoit uniquement ce descripteur et le verrou, et perd ses privilèges ; il ne réouvre jamais le disque. Les opérations utilisent des tampons alignés, 4 Mio par bloc, des données SHAKE-256 dépendant de l'adresse, une synchronisation tous les 64 Mio et à la fin, puis une relecture directe de toute la capacité logique annoncée. Les I/O courtes et erreurs ne sont pas assimilées à un succès. Le verrou exclusif protège des montages concurrents ordinaires ; ne pas lancer d'autre outil d'écriture sur ce disque. Linux 64 bits, O_DIRECT, BLKGETDISKSEQ et secteurs logiques 512 ou 4096 octets requis. Pas de repli tamponné, de `f3fix`, de réinitialisation USB ni de formatage automatique.

Le résultat conserve les octets écrits, relus, conformes et divergents, les durées, le premier secteur divergent, l'état de synchronisation et la méthode. Il ne prétend pas déterminer la capacité utilisable contiguë à partir du nombre d'octets conformes ni certifier la rétention après débranchement. Les paramètres du motif sont archivés dans le rapport final pour une future vérification en lecture seule après reconnexion. Rapports automatiques dans Documents/Mahal/Rapports, journal dans Journaux, catégorie distincte dans le comparatif (hors classement de débits). L'annulation, la perte de la fenêtre ou la batterie sous 10 % hors secteur déclenchent un arrêt coopératif et une tentative de synchronisation ; une I/O bloquée peut retarder l'arrêt. Un arrêt brutal peut empêcher la finalisation et le contenu initial n'est jamais restauré. Aucune reprise automatique. Éjection via le bouton dédié et les contrôles UDisks2 existants. Repartitionner et reformater la clé explicitement pour une prochaine utilisation.

F3 (`f3write` / `f3read`) reste disponible pour un volume vide. Le contrôle intégral de cette DEV n'appelle pas `f3probe` : ce dernier est un sondage rapide, tandis que le nouveau mode couvre chaque adresse logique. Voir https://github.com/AltraMayor/f3/blob/master/doc/usage.rst. Les tests de ce paquet sont des simulations et des I/O sur fichiers ordinaires ; la recette physique et GTK demeure nécessaire.


## RC4-dev3 — Contrôle FAT32 avant reprise

- Contrôle structurel non destructif avant montage de reprise/vérification, avec `fsck.fat -n -v` sur la partition démontée et revalidation d’identité.
- Refus si anomalie, contrôle impossible ou interruption ; aucune réparation ou reformatage automatique. Résultat, code, durée et extrait du journal dans les rapports.
- Tests automatisés sur simulations et image temporaire ; recette matérielle USB, GTK et Polkit indispensable. Le SHA-256 des fichiers reste obligatoire.
- La vérification après reconnexion de RC4-dev2 est conservée au programme. Les autres corrections de recette restent à réaliser.

Installer via la mise à jour DEV après la fin des tâches en cours.


## RC4-dev4 — Qualification SHA-256

- Contrôle de reprise initial en lecture seule. La divergence de même taille déclenche une seconde lecture source/cible après démontage, purge ciblée et remontage RO de la cible. Cache interne flash et cache du loop source non garantis.
- Empreintes stables, instables, source instable, anomalie transitoire et E/S distinguées. Toute incertitude bloque les écritures de la tentative ; la reprise liée est limitée à une vérification RO. Limite de 16 divergences. Aucune réparation FAT32 ni formatage automatique.
- Rapports : chemin, tailles lues, empreintes, heure, phase et état explicite ; volume non validé. Événements noyau consultables dans le journal E/S existant.
- Vérification finale intégrale obligatoire. Diagnostic exhaustif, réparation dédiée, test après reconnexion et recette physique restent à réaliser.

Installer via la mise à jour DEV après la fin des tâches en cours.


## RC4-dev5 — Vérification exhaustive

- Vérification RO exhaustive en présence de divergences stables, fichiers manquants et conflits ; arrêt au premier défaut de lecture ou instabilité. Comptage disjoint, couverture explicite, journal détaillé des anomalies archivé.
- Statuts de copie, intégrité, état du support et démarrage indépendants. Une vérification conforme après une alerte non résolue dans une chaîne de reprises ne réhabilite pas le support. Pas encore d'historique global par clé.
- La protection FAT32, le SHA-256 obligatoire, la limite de 16 divergences pour la reprise en écriture et les arrêts batterie sont conservés. Aucune nouvelle fonction de réparation en DEV5.
- Recette physique et tests GTK/Polkit avant promotion. Voir issue #1 pour les compléments de qualification USB/F3.

Installer via la mise à jour DEV après la fin des tâches en cours.


## RC4-dev6 — Réparation ciblée

- Action distincte depuis une vérification DEV5 complète en échec, uniquement si les anomalies sont réparables (manquants, tailles divergentes, SHA-256 stable, dossiers manquants). Confirmation explicite ; limite de 16 entrées et une tentative par chaîne liée. Aucun formatage ni réparation FAT32 automatique.
- Liste exacte reconstruite depuis le journal protégé. Nouveau contrôle intégral RO, identité, ISO et FAT32 validés ; deux lectures des fichiers autorisés avec remontage RO entre les lectures, confirmation des hashes antérieurs lorsqu'ils existent. Tout nouveau défaut, conflit, variation, lecture impossible ou espace temporaire insuffisant bloque la réparation. Les protections batterie, SWAP, réservation et montages restent actives.
- Après validation, création exclusive de fichiers temporaires, synchronisation ciblée, relecture SHA-256 avec conseil de libération du cache, recontrôle de l'original puis remplacement et synchronisation. Les conformes restent intacts ; résidus éventuels conservés en cas d'interruption, aucune suppression automatique. Le renommage FAT32 n'est pas une garantie transactionnelle en cas de coupure électrique. Vérification finale intégrale après démontage/purge ciblée/remontage RO obligatoire.
- Bilan de réparation, empreintes et événements durables dans les rapports existants. Une réparation échouée ou interrompue n'est pas relancée en écriture dans la même chaîne. Aucun succès de déploiement sans intégrité validée ; démarrage réel et qualification du support restent distincts.
- 14 tests supplémentaires prévus, dont plan exact, maintien des fichiers conformes, refus sur modification, espace, instabilité, annulation et copie temporaire corrompue. Recette USB, FAT32, GTK et Polkit indispensable.


## RC4-dev7 — Diagnostic ciblé en lecture seule

- Bouton « Diagnostiquer un fichier » : consultation d'une tâche archivée même clé débranchée, sélection des anomalies au-delà de l'aperçu borné, copie/export des paramètres pour un second ordinateur. Export TXT avec données JSON et procédure manuelle Linux sans Mahal ; aucune exécution privilégiée à partir d'un rapport exporté.
- Référence SHA-256 réutilisée uniquement si deux lectures source complètes concordantes sont archivées, sans contradiction ou journal incomplet. Sinon, ISO originale authentifiée par SHA-256, deux lectures du fichier source. La référence obtenue est conservée pour les contrôles suivants. Pas d'accès à l'ISO si référence fiable déjà disponible.
- Nouveau service distinct, réservation exclusive, identification support/volume et FAT32 sans réparation, démontage normal et purge ciblée avant chacune des deux lectures RO. Parcours par descripteurs sans lien symbolique ni franchissement de périphérique ; erreurs E/S et changement de montage bloquants. Empreintes, octets réels, durées et résultats conservés après chaque lecture ; pas de copie, réparation ou formatage. Les caches internes ne sont pas garantis invalidés.
- Distinction conforme ciblé, divergence stable, absence, instabilité/transitoire, lecture impossible/interruption. Aucun succès global, aucune levée d'alerte antérieure ni retrait automatique. Les alertes du diagnostic bloquent aussi les reprises en écriture et la réparation de la chaîne liée. Rapport séparé lié à l'origine sans remplacer l'ancienne tentative. Protection batterie, annulation et rapports existants conservés.
- Tests automatisés du nouveau module sur fichiers et simulations ; recette physique, GTK, Polkit, transitions de montage et test interordinateur indispensables. Import externe structuré et historique global restent au programme.
