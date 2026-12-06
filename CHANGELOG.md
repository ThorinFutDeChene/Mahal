## 2.0.0-rc4-dev20

- Archivage des sorties originales stdout/stderr fusionnées de F3write et F3read (classique, conservation, F3 à froid et relecture après reconnexion). Collecte octet par octet, préfixe borné à 16 Mio par invocation ; CR, octets invalides UTF-8 et messages d'erreur conservés tels quels. L'extrait historique et les critères de qualification restent inchangés. Chaque sortie est indépendante, liée à l'identifiant d'opération et au nom de l'outil ; fichiers privés et uniques dans Documents/Mahal/Journaux, manifeste initial puis manifeste final, empreinte SHA-256, tailles, code retour et indicateurs EOF/troncature/erreur. Pas d'écrasement d'archive existante. Stockage local non USB vérifié pour la collecte F3 ; une indisponibilité de journal est signalée séparément, ne masque pas une erreur du test et ne constitue pas un verdict USB. Synchronisation locale périodique et finale ; une coupure brutale peut laisser un préfixe et un manifeste initial seuls. La présence d'un fichier ne prouve pas sa complétude.
- F3probe : conservation supplémentaire de la sortie binaire originale bornée à 64 Kio en base64 dans le rapport JSON, avec SHA-256, code retour et troncature, avant suppression du marqueur de liaison du descripteur et décodage. Aucun changement de commande, du protocole natif ou des compteurs. Les données originales et l'extrait interprété restent distincts.
- FSCK du parcours F3 à froid et de la préparation de volume : copie bornée à 2 Mio de la sortie originale avant fermeture du fichier temporaire, y compris erreur et interruption coopérative. Journaux root protégés sous /var/lib/thorinux-cle-usb-v2/tool-outputs/<uid>/, export par l'utilisateur après contrôle du nom, de l'opération, du propriétaire, du type, de la taille et de l'empreinte. Une interruption avant copie (SIGKILL/coupure) peut perdre la sortie temporaire. Pas d'échange d'une sortie volumineuse sur le canal de contrôle privilégié ; petit extrait et métadonnées uniquement. Aucune commande FSCK nouvelle ni réparation. Les seuils de collecte des utilitaires existants restent en place, pas de nouveau quota disque global.
- FSCK de création/reprise/vérification : le journal original protégé fsck-fat.log reste intact ; export binaire borné à 2 Mio en fin de contrôle ou après interruption réconciliée, avec état de complétude et empreinte. Refus des fichiers spéciaux, liens, archives divergentes et sorties modifiées pendant lecture. L'export est indépendant de l'état d'intégrité et ne peut pas servir d'autorisation d'écriture. En cas d'arrêt de l'interface avant l'export des parcours F3 à froid/préparation, les journaux protégés créés restent consultables ; pas de réconciliation automatique de ces deux parcours dans cette DEV.
- Tests isolés de collecte binaire, limites, interruptions, erreurs d'écriture, métadonnées, conflits, chemins et conservation des preuves. La suite intégrale, l'installation Debian et la recette matérielle F3/FSCK restent requises. Vérifier notamment un long test, un arrêt volontaire, une sortie non ASCII, un échec FSCK, un dépassement de limite et les archives après fermeture de l'interface. Aucun changement des tests destructifs, du formatage, des fenêtres de synchronisation, de la politique batterie ou de l'historique de qualification. Prochain lot : DEV21 échange des qualifications entre machines.

## 2.0.0-rc4-dev19

- Nouveau parcours « Préparer un volume de test (effacer) », indépendant de la création bootable, de F3probe, du contrôle brut et de F3. Disque USB entier /dev/sdX démonté manuellement, sans montage visible ni SWAP actif, stockage USB physique unique, identité matérielle complète (modèle, capacité, série, VID/PID) et instance noyau ; affiche le disque et sa table de partitions. Aucun format par défaut. Confirmation saisie FORMATER /dev/sdX FAT32 ou EXFAT ; ne jamais débrancher le support pendant l'opération. Toutes les anciennes données du disque doivent être considérées perdues, même si une étape échoue.
- Autorisation Polkit, verrou système commun détenu par le superviseur et ses utilitaires, exclusion des autres opérations et mises à jour. Relecture de l'identité, de la table initiale, de la géométrie bloc, des montages et du SWAP avant toute écriture ; contrôle du support local des journaux. Précontrôle des outils et de l'alimentation sur secteur ou poste sans batterie ; l'absence de télémétrie ou le fonctionnement sur batterie empêche ce parcours destructif. Outils système aux arguments fixes, sans shell ni chemin fourni pour une partition arbitraire. Les utilitaires externes ouvrent à nouveau les chemins bloc ; les descripteurs conservés et les contrôles de frontière ne prouvent pas l'exclusion de toutes les races de hotplug, de remontage ou d'autres espaces de noms. Recette matérielle obligatoire avant validation stable.
- Création d'une nouvelle table GPT à une partition de données Microsoft, alignée, sans ESP et sans ISO. Vérification du parent, du type GPT, du nouveau PARTUUID, du début et de la capacité de partition et de la taille de secteur. Formatage rapide FAT32 ou exFAT (exfatprogs recommandé, contrôle de sa présence avant GPT). Étiquette fixe MAHALTEST ; aucun f3fix, aucune réduction automatique de capacité, aucun effacement sécurisé, aucune réparation. Refus si la géométrie est hors du profil (réserves d'alignement bornées à 16 Mio, taille minimale prudente et limite FAT32 de 2^32-1 secteurs) ou si une partition est remontée. Pas de démontage forcé. Si la batterie ou une demande d'arrêt survient après GPT, ne pas commencer le formatage ; si elle survient pendant mkfs, laisser l'appel terminer, synchroniser si l'identité est encore certaine, puis interrompre les étapes restantes. Un outil bloqué peut retarder l'arrêt.
- Synchronisations ciblées par descripteurs, relecture FSCK -n sans réparation sous revendication bloc exclusive RO, vérification du secteur de démarrage (BPB FAT32, marqueur exFAT), identification blkid et comparaison à l'inventaire. Aucun succès si un contrôle, une synchronisation, un code retour ou une identité reste incertain. Aucun montage ni test F3 automatique ; monter MAHALTEST manuellement puis lancer F3. Un formatage réussi ne démontre ni intégrité, ni capacité utilisable, ni démarrage, ni réhabilitation d'une clé. Les archives de qualification précédentes restent intactes.
- Journal d'étapes et résultats bornés des commandes (troncature explicite) enregistré dans un fichier root protégé distinct par identifiant de préparation, sous /var/lib/thorinux-cle-usb-v2/test-volume-preparation/<uid>/ ; export TXT/JSON dans Documents/Mahal/Rapports via le processus utilisateur. En cas d'interruption, la dernière étape durable indique une modification possible ; aucune restauration, reprise ou nouvelle écriture automatique. Les rapports de préparation ne participent pas aux verdicts de qualification. Les rapports déjà présents ne sont pas remplacés.
- 27 nouveaux tests isolés de protocole et de flux simulé : refus avant GPT, contrôle batterie, changement d'instance, géométrie et type GPT, erreurs mkfs/synchronisation/FSCK/identification, arrêt, contrôle des deux formats, persistance de la trace et absence de verdict d'intégrité. Suite complète et construction Debian exigées avant publication. Recette matérielle distincte sur une clé USB sacrifiable saine (FAT32 puis exFAT, automontage désactivé si nécessaire, vérification de la capacité de partition et de la structure, montage manuel, test F3 séparé). Tester également un support dégradé et les refus sur cible montée ; ne pas provoquer de déconnexion pendant une écriture. Prochain lot : DEV20 archivage intégral et borné des sorties F3/FSCK.

## 2.0.0-rc4-dev18

- Politique adaptative expérimentale limitée au moteur de copie et reprise en écriture. Profil historique (64 Mio par fichier, 256 Mio ou 10 s par volume), protégé (32 Mio, 128 Mio ou 5 s) sur batterie confirmée, réserve RAM < 1,5 Gio, politique mémoire limitée/critique ou Dirty+Writeback >= 512 Mio ; élargi (128 Mio, 512 Mio ou 20 s) uniquement sur secteur confirmé, télémétrie fraîche, politique mémoire normale, réserve de 2 à 4 Gio selon la RAM totale, PSI mémoire full avg10 <= 2 %, PSI I/O full avg10 <= 5 %, Dirty+Writeback <= min(256 Mio, réserve/8), observations continues sur 6 s et deux syncfs périodiques réussis, non vides et <= 10 s. Un appel de synchronisation lent (>10 s), un manque de données ou une rupture d'observation annule l'élargissement ; l'état historique ou protégé est réévalué au prochain point de copie. Aucun seuil ne représente une certification de persistance ou une garantie de performance.
- Conservation de tous les contrôles d'identité et de montage, synchronisations de fin de fichier et de copie, pauses, arrêt propre, réparation et vérification froide. Un fichier plus petit déjà synchronisé en profil protégé reçoit aussi la synchronisation finale. Aucun changement de F3, des benchmarks, des pilotes, du SWAP ou des paramètres noyau. Aucun passage automatique en écriture supplémentaire. Les seuils sont vérifiés après les blocs de copie de 4 Mio ; le dépassement d'un seuil après changement de profil et les appels noyau bloquants ne sont pas bornés par cette politique. Aucun fdatasync ou syncfs interrompu pour respecter une durée cible.
- Profil et fenêtres effectives dans les détails de la trace DEV17, synthèse JSON et rapport de création. Le compteur d'évaluations n'est ni un nombre d'appels ni une mesure de temps. La politique de mémoire DEV16, la protection batterie DEV15 et l'ordonnanceur restent indépendants et prioritaires ; la télémétrie non fraîche ne permet jamais d'élargir la fenêtre. La latence observée du support n'autorise pas une extrapolation à d'autres clés.
- Dix nouveaux tests de politique et de déclenchement intégrés à la suite existante. Recette comparative DEV17/DEV18 obligatoire sur support sain sacrifiable, même ISO, même port et même machine, avec contrôle SHA-256 intégral après démontage/remontage RO. Mesurer débit, temps total, temps par méthode et déclencheur, coût de trace locale, RAM/Dirty/Writeback/PSI et réactions aux pauses et annulations. Ne pas interpréter le succès logiciel comme une recette matérielle ni annoncer un gain non mesuré. Les seuils de cette DEV sont des valeurs expérimentales fixes, non des réglages utilisateur. Prochain lot : DEV19 préparation sécurisée des volumes de test.

## 2.0.0-rc4-dev17

- Retour de recette : 1 997 synchronisations, 13 627,72 s cumulées (95,36 % de la phase de copie), sans distinction suffisamment précise des déclencheurs. Ce temps ne représente pas un gain récupérable garanti : les écritures nécessaires, le cache et le support peuvent en expliquer une partie.
- Aucun changement des fenêtres historiques de 64 Mio par fichier, 256 Mio ou 10 s par lot, ni des synchronisations de fin de fichier, de fin de copie, de réparation, de pause ou d’arrêt propre. Trace les fdatasync et sync -f du moteur, ainsi que les purges blockdev --flushbufs en catégorie distincte. Les contrôles d’identité et de montage restent obligatoires après la journalisation de début, avant l’appel. Un refus avant appel ne compte pas comme un appel exécuté. Pas de modification des paramètres du noyau, du SWAP, des pilotes ou des profils F3/benchmark.
- Chaque entrée comporte méthode, périmètre, déclencheur, phase, numéro de séquence, compteurs logiques, volume accepté depuis le dernier sync -f réussi, taille/âge de lot, position et octets depuis le précédent fdatasync si applicables. Contexte avant/après : RAM disponible, Dirty/Writeback, SWAP libre, PSI mémoire et I/O, compteurs bloc du disque réidentifié par DiskReader (secteurs de 512 octets), débit de liaison si disponible. Les différences de compteurs sont des observations du périphérique entier sur l’intervalle de collecte, pas des octets certifiés persistants dans la mémoire flash. Les délais de validation et de collecte locale sont séparés du chronométrage de l’appel.
- Journal append-only sync-events.jsonl dans le dossier protégé de la tâche : début et résultat, synchronisés localement ; archivage incrémental vers Documents/Mahal/Journaux/*_sync.jsonl, contrôle des appariements à la fin ou après interruption, sans réécriture des archives contradictoires. Une erreur de collecte ou d’archivage ne valide pas un appel manquant et ne masque pas une erreur E/S. Après défaillance du journal, conservation du préfixe et signalement d’une trace incomplète. Les mesures d’une ancienne tâche restent inchangées. Les purges bloc et les synchronisations d’arrêt ne sont plus confondues avec le temps de synchronisation de la copie. Agrégats par méthode et déclencheur, nombre, échecs/refus, cumul, moyenne, min/max et classes de latence. Le journal de performance n’est pas un checkpoint de reprise, et n’autorise aucune écriture privilégiée.
- 16 tests isolés réalisés (12 moteur/trace, 4 validation d’archive). Un test d’export incrémental supplémentaire intégré à la suite complète ; compilation et non-régression exigées avant publication. Recette sur support sain, mesures avant/après et coût des écritures de télémétrie locale à mesurer. La trace ajoute des lectures sysfs et des fsync du journal sur le stockage local ; elle ne réduit ni ne remplace les synchronisations USB. Les compteurs bloc et mesures mémoire peuvent être indisponibles. L'instrumentation détaillée ne couvre pas les appels internes des utilitaires externes ou les synchronisations implicites du noyau. Prochain lot : DEV18, politique adaptative bornée et validée comparativement.

## 2.0.0-rc4-dev16

- Retour de recette Carrefour : quatre pauses malgré environ 9,87 à 9,99 Gio de RAM disponible, PSI mémoire full avg10 de 16,96 à 19,22 %. Ce signal seul ne démontre ni épuisement RAM ni cause matérielle. Les attentes I/O, l'écriture différée et le throttling cgroup sont distingués ; aucune attribution causale automatique à la clé ou au SWAP.
- Nouvelle politique commune des tâches coordonnées et du parcours historique : garde immédiate si MemAvailable < 512 Mio ou indisponible. PSI mémoire full avg10 >= 10 % ne déclenche la protection critique qu'avec une réserve inférieure au seuil de corrélation (20 % de MemTotal, borné de 2 à 4 Gio) et un dépassement continu constaté pendant au moins 6 s. Un échantillon manquant ou une interruption de cadence réinitialise les temporisations ; la mémoire indisponible demeure un cas critique. Les appels rapprochés des deux services ne multiplient pas artificiellement la durée. En dessous de 1,5 Gio, parallélisme limité sans bloquer la seule tâche éligible ; pression corrélée >= 3 % confirmée 4 s peut également limiter à une tâche. Les valeurs sont une politique de sécurité, pas une prédiction d'OOM.
- Hystérésis conservée et renforcée : reprise après réserve minimale 768 Mio, corrélation PSI/RAM acceptable et stabilité 6 s ; une tâche prioritaire reprend d'abord, puis retour au parallélisme après 6 s de stabilité de réserve (au moins 2 Gio et, si proche du seuil de corrélation, PSI full <= 1 %). Verrou système, acquittement de pause après synchronisation ciblée, priorité utilisateur, annulation et arrêt batterie indépendants conservés. Un état critique persistant 120 s continue d'entraîner l'arrêt prudent. Aucun contournement de la protection batterie DEV15.
- Télémétrie : MemAvailable/MemTotal, Dirty, Writeback, cache, pages anonymes, SWAP total/libre et compteurs pswpin/pswpout en pages ; PSI mémoire et I/O distincts some/full, avg10/60/300 en pourcentage de temps bloqué, total en microsecondes. Relevés structurés, deltas de SWAP entre relevés, consommation cgroup si disponible. Les PSI I/O, Dirty/Writeback et SWAP éclairent la décision, sans déclencher seuls la suspension. Le cgroup mémoire reste inchangé. Journal de transitions (motifs explicites et contexte), dernier relevé et derniers 48 événements dans state.json, bilan et aperçu ; le journal des opérations conserve les transitions antérieures. Affichage PSI séparé et `mahal --memory-status` en JSON (lecture seule, décision instantanée sans historique partagé).
- 18 nouveaux tests mémoire, 12 essais de politique/priorité, pauses et arrêts dans un banc isolé, dont simulation Carrefour à 19,22 % avec 9,87 Gio disponibles, pression réelle, temporisation, seuils et échec de synchronisation avant acquittement. La suite intégrale, l'adaptateur F3 et l'image FAT32 de test doivent passer avant publication. Les recettes matérielles et les mesures comparatives sur support sain restent à effectuer. Aucune modification du SWAP, de sysctl, des limites mémoire cgroup, de la fréquence des synchronisations ou des paramètres USB. Pas de garantie face à un OOM, une limitation mémoire externe ou un appel noyau bloquant. Les benchmarks à worker exclusif conservent leurs protections existantes ; ce changement d'ordonnancement concerne les tâches du moteur de création/reprise/vérification et diagnostic ciblé. Prochain lot : instrumentation des synchronisations avant optimisation adaptative.

## 2.0.0-rc4-dev15

- Surveillance système conservée : arrêt coopératif sous 10 % lorsque l'alimentation par batterie est confirmée, sans arrêt sur secteur. Détection des sources, absence/indisponibilité des relevés et charge agrégée selon unités compatibles inchangées. Enrichissement des relevés sysfs : capacité pleine/de conception par batterie, indicateur de santé minimal connu (partiel si nécessaire), puissance ou courant, estimation du temps avant le seuil de 10 %. Aucun chiffre inventé à partir du pourcentage seul. Prévision seulement pour des batteries toutes déclarées en décharge, avec couples énergie/puissance ou charge/courant homogènes, positifs et cohérents ; les unités ne sont pas mélangées. Une puissance instantanée ne garantit pas la durée restante.
- Avertissement à 20 % ou moins, capacité pleine/de conception à 60 % ou moins, réserve estimée à 15 minutes ou moins, alimentation/charge/autonomie inconnue. Avertissement avant lancement/reprise, diagnostic ciblé, benchmark/F3, contrôle brut, nettoyage F3, relecture après reconnexion et installation APT en l'absence de secteur confirmé ; annulation par défaut. Le seuil critique sous 10 % reste bloquant au contrôle privilégié. Les seuils préventifs sont des constantes de cette DEV ; pas de réglage utilisateur introduit.
- Arrêt anticipé lorsque le temps estimé jusqu'au seuil de 10 % est inférieur ou égal à cinq minutes sur batterie, confirmé par trois relevés espacés d'au moins une seconde (écart maximal cinq secondes). Réinitialisation de la confirmation après un relevé non critique, un changement de source/méthode/packs ou une interruption de la cadence. Les appels forcés au même instant ne comptent pas plusieurs fois. L'arrêt est verrouillé dès son déclenchement, même si le secteur revient. Aucun arrêt fondé seulement sur l'usure, un relevé inconnu ou une estimation non validée. Ces relevés concordants ne constituent pas une mesure indépendante de la capacité ni une garantie contre les coupures instantanées.
- Journal d'alimentation : événement initial, changement de source ou de catégorie d'alerte, secteur débranché, raison d'arrêt (seuil de charge ou réserve estimée). Relevés structurés, derniers 64 événements et compteur dans le bilan ; lignes durables dans le journal système des tâches, et événements transmis aux dialogues benchmark/F3 et relecture pour archivage utilisateur. Les changements d'alimentation n'altèrent ni la phase, ni le pourcentage ni le statut d'une tâche. L'échec d'un callback de journalisation ne supprime pas l'arrêt déjà déclenché. Les diagnostics et tests sans interface disposent de la même politique dans leur worker ; `mahal --power-status` donne les mesures et les alertes disponibles.
- Aucun changement des frontières destructives, du SWAP, des paramètres noyau, du formatage, de la politique mémoire ou du rythme des synchronisations. Arrêts et finalisations existants conservés, checkpoint si disponible, pas d'éjection automatique pour un arrêt batterie. Les workers de qualification n'acquièrent aucun privilège supplémentaire. Une opération bloquée dans un appel noyau peut retarder la surveillance coopérative ; ne pas couper brutalement APT ou interrompre une synchronisation pour provoquer un arrêt. Pour APT, avertissement et précontrôle avant installation, pas d'annulation automatique d'une installation déjà lancée. Une coupure électrique matérielle brutale peut rester inévitable. Pas de prédiction fiable de la durée totale d'une tâche avant inventaire ; utiliser le secteur pour les travaux longs.
- 19 nouveaux tests de politique et de notification et neuf tests historiques batterie repris dans la recette isolée. La suite intégrale et la vérification des octets du paquet sont obligatoires pour la publication. La recette réelle sysfs, secteur/batterie, GTK, Polkit et arrêt coopératif reste nécessaire ; aucun retrait brutal ni test destructif n'est imposé par la compilation. Prochain lot : analyse et correction des pauses mémoire, avant instrumentation et adaptation des synchronisations.

## 2.0.0-rc4-dev14

- Historique F3 classique et à froid : relecture stricte des compteurs originaux, cohérence avec les compteurs archivés, codes retour, synchronisation et couverture avant toute observation positive. Une perte mesurée reste négative même si l'archive annonce un succès. Confirmation explicite de synchronisation ; anciennes archives compatibles conservées, anciennes preuves insuffisantes affichées comme non concluantes. Contrôle renforcé des compteurs du test brut.
- Réconciliation des rapports F3 à froid interrompus après archivage du manifeste : alignement du statut terminal, conservation de la référence et des anomalies, aucune lecture conforme supposée. Refus de relecture si la synchronisation explicite a échoué.
- Nettoyage F3 : nouvelle vérification du montage, du dossier et de son contenu après fsync avant rmdir. Aucun nettoyage automatique des données de test ou des anciens rapports.
- Audit RC4 embarqué, matrice R01–R28, écarts et recettes restant à effectuer. Aucun changement de politique mémoire, de synchronisation de la copie ou de formatage automatique dans cette consolidation. La suite intégrale, l'adaptateur C, la recette FSCK sur image temporaire et le contrôle du contenu du paquet sont obligatoires pour la publication. La recette matérielle est distincte ; aucune promotion stable automatique.

## 2.0.0-rc4-dev13

- Profil « F3 à froid » : volume FAT/exFAT déjà formaté, vide, sauvegardé, identifié et monté RW ; contrôles de sélection, UUID/PARTUUID, géométrie, identité matérielle, SWAP, montages et périphérique USB physique. F3 et l'outil FSCK correspondant doivent être disponibles avant écriture. Aucun partitionnement, formatage ou effacement préalable automatique. F3write non privilégié, couverture de l'espace libre, synchronisation durable et manifeste conservé avant toute lecture. Le profil classique et le profil de rétention DEV12 restent disponibles.
- Cycle automatique après écriture : fermeture des descripteurs de fichiers et du montage, démontage normal UDisks, vérification de l'absence de montages, réservation conservée, ouverture exclusive RO de la partition, vérification BLKGETDISKSEQ, taille et identité, FSCK -n sans réparation, purge ciblée BLKFLSBUF, revalidation et fermeture du descripteur. Remontage UDisks en RO, nosuid,nodev,noexec et nouveau contrôle du montage et du superbloc réellement RO avant F3read non privilégié. Un canal local borné permet exclusivement la demande de purge de cette partition ; aucun chemin ou commande arbitraire transmis au superviseur. Pas de reset USB, pas de purge globale, pas de garantie d'invalidation du cache interne. Une transition refusée, un arrêt ou un contrôle structurel non concluant conserve les fichiers et n'autorise aucun succès. Annulation, batterie et verrou maintenus. UDisks peut refuser la transition suivant les droits et la session ; inspecter le montage résiduel, ne jamais forcer ni reformater automatiquement.
- Manifeste de l'écriture complète transmis au rapport avant la transition. Première lecture F3 en RO sans réécriture, compteurs, durée, identité, contexte machine/port/liaison, durée de synchronisation et de transition. Les fichiers restent présents après réussite et sont exploitables par « Relire après reconnexion » de DEV12. Historique distinct des résultats FSCK et F3 ; une lecture positive exige le cycle RO et des compteurs cohérents, aucune levée automatique d'alerte. La sauvegarde du manifeste dépend de l'archivage utilisateur ; une interruption brutale peut laisser un dossier sans référence exploitable.
- Bouton « Nettoyer F3 » : sélection d'un rapport initial et d'un volume concordant monté manuellement en RW. Confirmation NETTOYER-F3, réservation système, vérification du manifeste complet et des fichiers sans liens, refus des fichiers étrangers et des changements d'identité ; suppressions non récursives par descripteurs, synchronisation et compteur des fichiers effectivement supprimés. Nettoyage partiel explicitement signalé. Aucune suppression de rapports historiques, aucune réhabilitation.
- Historique USB : synthèse par périmètre distinguant F3probe, F3 classique, F3 à froid, test brut intégral et relectures F3/brutes après reconnexion ; résultats positifs limités, anomalies et essais manquants séparés. Les axes FSCK, intégrité, stabilité et démarrage restent indépendants. Aucun verdict global de fiabilité.
- 34 tests du nouveau module sur fichiers temporaires et simulations, deux tests supplémentaires de F3write seul intégrés à la suite de compilation. Tous les tests existants restent activés. Recette réelle UDisks/Polkit, FSCK FAT/exFAT, exclusivité bloc, protection batterie, interruption et montages indispensable. Pour exFAT, exfatprogs doit fournir fsck.exfat. La création facultative d'un volume dédié, les sorties F3 longues intégrales et l'import natif des passes de qualification interordinateurs restent à traiter séparément. Aucun périphérique physique n'est utilisé par la compilation ou les tests automatisés.

## 2.0.0-rc4-dev12

- Nouveau bouton « Relire après reconnexion ». Sélection d'un rapport initial local, contrôle de l'identité déclarée exacte (modèle, capacité, VID/PID, séries), géométrie, instance disque et confirmation explicite du retrait sécurisé et de la reconnexion physique. Refus de la même instance noyau pendant le même démarrage ; distinction du changement de démarrage et des anciennes archives sans boot_id. Ce contrôle ne prouve pas une coupure d'alimentation. Rapports et données utilisateur jamais une autorisation d'écriture. Aucun formatage, réparation, éjection automatique ni nouvelle écriture de données de test.
- Relecture brute des motifs SHAKE-256 d'un contrôle initial ayant intégralement écrit et confirmé la synchronisation, y compris les archives DEV2 et suivantes si identité et paramètres suffisants. Descripteur O_RDONLY, O_EXCL, O_DIRECT, identité et géométrie revalidées, disque entier démonté, réservation système, Polkit et worker sans privilèges, protection batterie et arrêt. Comparaison de chaque secteur logique au motif initial, compteurs exacts, première divergence et durée ; interruption ou lecture incomplète jamais positives. Aucune réouverture de la cible par le worker, aucune réécriture, pas de fsync d'un nouveau contenu. Pas de relecture exhaustive F3probe.
- Profil supplémentaire « F3 — conserver pour relecture (FAT32/exFAT) ». Le profil F3 classique continue de nettoyer après réussite. Le nouveau profil conserve le dossier et les fichiers après réussite, consigne le manifeste compact (nom du dossier, nombre de fichiers consécutifs, taille finale, couverture et synchronisation), UUID/PARTUUID et instance noyau. Une passe F3read ultérieure exige un remontage manuel réellement RO et un seul volume identifié, sans SWAP ni montage concurrent ; vérification par descripteurs de l'inventaire exact, aucun lien symbolique, aucun fichier étranger, appel du binaire F3read fixe uniquement, conservation des fichiers. Les anciens fichiers supprimés ou les écritures incomplètes ne sont pas récupérables. Le dossier reste sur la clé jusqu'à une suppression explicite ultérieure ; pas de suppression automatique par ce module. Le premier F3read reste dans le protocole actuel ; automatisation du démontage/purge/remontage RO entre f3write et f3read, préparation et nettoyage ciblé restent au lot suivant. Un arrêt brutal avant l'archivage final peut laisser des fichiers sans manifeste exploitable.
- Rapports distincts « relecture-brute » et « relecture-f3 », lien vers le rapport initial, contexte hôte/port/liaison, durée et octets contrôlés/perdus, compteurs F3 et sortie terminale bornée selon le protocole existant. Historique par support : observation limitée au périmètre, pas de comparaison trompeuse de débits avec un test d'écriture, conservation des anomalies antérieures ; les incohérences de compteurs et les sorties F3 contradictoires sont non concluantes. La relecture conforme n'est pas une réhabilitation ni un test de démarrage. L'import externe natif des passes F3/brutes et l'archivage intégral des sorties longues restent à compléter.
- 36 tests du module, deux tests de rétention F3 intégrés, maintien des 54 tests de l'historique et 38 tests d'échange. Recette réelle USB, démontage/reconnexion, RO FAT32/exFAT, O_DIRECT et interface GTK/Polkit indispensable. Aucun périphérique physique n'est utilisé par la compilation ou les tests automatisés.

## 2.0.0-rc4-dev11

- Dans « Capacité / disque entier (effacer) », profils distincts F3probe rapide destructif et contrôle intégral brut. Confirmation dédiée F3PROBE (EFFACER réservé au contrôle intégral), sauvegarde et démontage préalable, disque USB entier identifié, SWAP, montages, géométrie, instance noyau, périphérique USB physique, réservation et batterie vérifiés. Aucun formatage, réparation, f3fix, réduction de partition ni réhabilitation automatique. Le test rapide ne mesure pas la couverture exhaustive et ne certifie pas la fiabilité.
- F3probe 8.0/9.0 avec protocole sans reset USB, options fixes --destructive --time-ops --reset-type=2. F3 et compilateur système (gcc/libc6-dev recommandés) nécessaires à ce profil ; autres versions refusées jusqu'à validation. Le superviseur ouvre uniquement le descripteur bloc exclusif O_DIRECT déjà utilisé pour le test intégral et conserve son verrou. Le worker sans privilèges compile un petit adaptateur C GPL-3.0-only dans un répertoire temporaire, sans transmettre le descripteur au compilateur. L'adaptateur chargé uniquement dans F3probe refuse root, vérifie le descripteur, son identité et sa taille et le duplique (aucune réouverture d'un chemin /dev/sdX). Le chemin fictif n'est pas un périphérique ; une interposition non fonctionnelle ne peut pas ouvrir la cible par ce chemin. Marqueur de liaison obligatoire, verrou hérité, arrêt sur disparition/changement, batterie, annulation et durée préventive maximale de 2 h. Synchronisation du descripteur d'origine et recontrôle final avant résultat. Aucun changement de permission globale, pas de reset USB. Recette réelle de l'interposition indispensable.
- Détection et journalisation version F3 et paquet, code retour, sortie originale bornée à 64 Kio (dépassement ou encodage inconnu non concluant), temps mesuré et durées F3, blocs annoncés/utilisables, taille de bloc exacte, Module et cache estimé distincts, need-reset, E/S cumulées et non couverture unique. Contrôle strict de cohérence entre compteurs, verdict et code de retour ; valeurs Go et Gio dérivées des octets. Pas de pourcentage fictif ni de débit de copie soutenu déduit de F3probe. Informations de machine, port, liaison et échantillon de journal noyau selon droits. Un échec de synchronisation ou une interruption ne vaut jamais succès.
- Historique : nouvel axe de mesure de capacité, relecture stricte de la sortie native et du code retour à partir du rapport. Un déficit confirmé est une anomalie bloquant le déploiement dans l'interface (comme les autres archives utilisateur, sans autorité privilégiée). Une réussite ne supprime aucune alerte d'intégrité ou de stabilité. Les notes F3probe externes déjà importées sont désormais interprétées à titre déclaratif si le format complet reconnu est cohérent ; code retour et provenance non authentifiés, aucune validation native et pas de levée d'alerte.
- 33 tests supplémentaires du module et de l'intégration historique, trois scénarios supplémentaires du superviseur en simulation. Les 54 tests du registre et les 38 tests d'échange sont à maintenir. La compilation de l'adaptateur est vérifiée sur des fichiers temporaires ; aucun disque physique utilisé dans les tests automatisés. Recette matérielle F3 8/9, GTK, Polkit, annulation, changement de cible, synchronisation et archives requise avant validation stable. Relecture après reconnexion et qualification F3 avancée restent programmées.

## 2.0.0-rc4-dev10

- Depuis le diagnostic ciblé DEV7, export d'un kit local : référence JSON versionnée, utilitaire Python autonome GPL-3.0 et procédure Linux. Aucune ISO nécessaire si une référence SHA-256 fiable est déjà archivée. Export structuré refusé si référence ou identité matérielle insuffisante ; recalculer la référence depuis l'ISO avec Mahal si nécessaire. L'ancien export TXT reste disponible. Les données de diagnostic (identifiants, chemin relatif et empreintes) restent locales, à partager uniquement avec les personnes autorisées.
- Sur un autre Linux sans Mahal, deux lectures successives d'un fichier sur une partition GPT/EFI FAT32 montée RO, après préparation manuelle déclarée (fsck.fat sans réparation et purge ciblée). L'utilitaire non privilégié vérifie l'identité déclarée exacte, UUID/PARTUUID, absence de montage concurrent, de SWAP et de périphériques complexes, options RO et montage par descripteurs sans lien symbolique. Nouveau montage exigé pour la seconde lecture ; machine identique et première passe compatible. Aucun montage, accès bloc en écriture, formatage, réparation, éjection ou commande privilégiée déclenchés. Les caches internes ne sont pas garantis invalidés ; la préparation reste déclarative. Enregistrer les résultats sur le disque interne, sans remplacer un fichier existant.
- Import explicite depuis Historique USB : validation bornée du JSON, champs et empreinte de transport, recalcul du verdict, aperçu avant confirmation. Référence, lectures, dates, durées, hôte pseudonyme, port, liaison et provenance externe conservés. Une empreinte de transport n'est pas une signature. Les rapports importés sont déclaratifs, stockés séparément dans Documents/Mahal/Imports USB, dédupliqués ; les variantes contradictoires sont conservées. Les résultats d'un seul fichier ne constituent pas une qualification du support entier. Une anomalie externe de stabilité exactement concordante peut bloquer le déploiement dans l'interface selon la politique DEV9, mais ne constitue jamais une autorité privilégiée. Aucun import de commande ou de point de reprise, aucun changement des états protégés. Les résultats positifs n'effacent pas les incidents.
- Import d'une ancienne sortie F3probe texte pour un support sélectionné dans l'historique (identité exacte déclarée). Sortie conservée, sans interprétation ni capacité évaluée automatiquement ; l'association est manuelle. L'intégration et l'analyse F3probe restent prévues en DEV11.
- Commandes utilisateur : `mahal --export-file-diagnostic ID_TACHE CHEMIN_RELATIF`, `mahal --preview-usb-diagnostic RESULTAT.json`, `mahal --import-usb-diagnostic RESULTAT.json --confirm`. L'import des relevés F3probe texte est disponible dans Historique USB, après sélection d'un support identifiable.
- 38 tests nouveaux de l'échange et de l'intégration, 54 tests de non-régression du registre. Recette réelle interordinateur, montage RO, GTK et intégration du paquet indispensables.

## 2.0.0-rc4-dev9

- Consultation automatique de l'historique à la sélection d'un support et lors des reprises/réparations, diagnostics et tests. Lecture locale asynchrone et annulable ; aucune écriture USB déclenchée par la consultation. Distinction anomalies de contenu et de structure, incidents de lecture cible ou corruption mesurée, alertes non concluantes, identité ambiguë et historique partiel. Aucune absence d'alerte ne certifie la fiabilité.
- Refus préventif des créations, reprises et réparations de déploiement depuis l'interface en présence d'une anomalie grave (stabilité cible ou qualification négative) sur un tuple matériel exactement concordant. Pas de rapprochement à partir de la seule série, du modèle, du port ou d'un UUID. Les autres tuples et identités insuffisantes ne sont pas assimilés. Les tests de qualification et diagnostics RO restent accessibles, avec avertissement et confirmations existantes ; aucune réhabilitation automatique par un résultat positif.
- Le lanceur privilégié contrôle séparément les états protégés de ses propres tâches (dossiers/fichiers root non modifiables par l'utilisateur, pas de suivi de liens, lecture bornée). Il refuse les écritures de déploiement lorsque ces états concordants montrent une instabilité cible et conserve l'alerte dans les vérifications RO indépendantes. Les archives utilisateur ne sont jamais une autorité privilégiée : le refus lié aux seules archives de benchmark/F3 concerne l'interface. L'identité déclarée n'est pas une preuve d'unicité ; le contrôle est local à l'utilisateur et aux historiques disponibles, pas un verrou matériel. Les protections DEV3–DEV7 restent actives.
- Commande utilisateur `mahal --support-warning-json /dev/sdX` pour examiner séparément les deux historiques, sans écriture. Bilan du contrôle protégé archivé dans les nouvelles tâches lorsqu'une alerte est présente. Historique incomplet signalé, aucune assimilation à un résultat sain.
- Correction du raccordement du sélecteur brut : validation du disque entier, SWAP, montages et périphérique USB physique avant confirmation destructive. Deux tests moteur supplémentaires.
- 20 nouveaux tests du module, plus les 34 tests de non-régression de l'historique. Recettes matérielles USB, GTK, Polkit et suite complète sur Ubuntu indispensables. Import interordinateur et qualification F3 avancée restent au programme.

## 2.0.0-rc4-dev8

- Bouton « Historique USB » et commande utilisateur `--qualification-history-json`. Historique indépendant du comparatif de débit ; lecture seule des rapports Documents/Mahal/Rapports, Benchmarks et des anciens dossiers XDG de benchmarks/diagnostics. Aucune base distante, aucune réécriture, aucun effacement, aucune opération USB déclenchée.
- Association stricte sur modèle, capacité annoncée exacte, VID/PID et série(s) disponible(s), sans utiliser le nom /dev, le port ou l'UUID comme identité matérielle. Un champ absent n'est pas un joker. Identités insuffisantes visibles séparément ; séries contradictoires signalées. Identité déclarée non garantie unique. Pas de rapprochement forcé de deux supports.
- Résultats indépendants par opération et axe, périmètre, dates, version, machine pseudonyme locale, port, liaison, volumes et journaux disponibles. Distinguer anomalies, avertissements non concluants et résultats positifs limités. Dernier résultat par axe ET historique des anomalies conservé : aucune réhabilitation automatique, aucune certification de fiabilité. F3probe et démarrage réel non déduits d'un test F3, brut ou SHA-256. Compteurs de couverture contrôlés pour les qualifications F3 et bloc ; un code positif avec pertes ne vaut pas succès.
- Dédupliquer les copies strictement identiques, conserver les variantes contradictoires et signaler les erreurs de lecture, limites et données manquantes. Les anciens rapports incomplets ne sont pas inventés. Enregistrement de l'identité initiale dans les nouveaux rapports de création/vérification et de benchmark interrompus ; contexte machine/version ajouté au diagnostic USB. Correction du nom de variable qui masquait le mode brut dans l'archivage des progressions de benchmark.
- 34 tests nouveaux du module prévus, sur fichiers temporaires et données simulées. Recette réelle de l'historique, GTK et archives locales indispensable. Les archives utilisateur restent des données de consultation, jamais une autorisation d'écriture. Avertissement à la sélection (DEV9), import interordinateur (DEV10), qualification F3 avancée et relecture après reconnexion restent à développer.

## 2.0.0-rc4-dev7

- Bouton « Diagnostiquer un fichier » : consultation d'une tâche archivée même clé débranchée, sélection des anomalies au-delà de l'aperçu borné, copie/export des paramètres pour un second ordinateur. Export TXT avec données JSON et procédure manuelle Linux sans Mahal ; aucune exécution privilégiée à partir d'un rapport exporté.
- Référence SHA-256 réutilisée uniquement si deux lectures source complètes concordantes sont archivées, sans contradiction ou journal incomplet. Sinon, ISO originale authentifiée par SHA-256, deux lectures du fichier source. La référence obtenue est conservée pour les contrôles suivants. Pas d'accès à l'ISO si référence fiable déjà disponible.
- Nouveau service distinct, réservation exclusive, identification support/volume et FAT32 sans réparation, démontage normal et purge ciblée avant chacune des deux lectures RO. Parcours par descripteurs sans lien symbolique ni franchissement de périphérique ; erreurs E/S et changement de montage bloquants. Empreintes, octets réels, durées et résultats conservés après chaque lecture ; pas de copie, réparation ou formatage. Les caches internes ne sont pas garantis invalidés.
- Distinction conforme ciblé, divergence stable, absence, instabilité/transitoire, lecture impossible/interruption. Aucun succès global, aucune levée d'alerte antérieure ni retrait automatique. Les alertes du diagnostic bloquent aussi les reprises en écriture et la réparation de la chaîne liée. Rapport séparé lié à l'origine sans remplacer l'ancienne tentative. Protection batterie, annulation et rapports existants conservés.
- Tests automatisés du nouveau module sur fichiers et simulations ; recette physique, GTK, Polkit, transitions de montage et test interordinateur indispensables. Import externe structuré et historique global restent au programme.

## 2.0.0-rc4-dev6

- Action distincte depuis une vérification DEV5 complète en échec, uniquement si les anomalies sont réparables (manquants, tailles divergentes, SHA-256 stable, dossiers manquants). Confirmation explicite ; limite de 16 entrées et une tentative par chaîne liée. Aucun formatage ni réparation FAT32 automatique.
- Liste exacte reconstruite depuis le journal protégé. Nouveau contrôle intégral RO, identité, ISO et FAT32 validés ; deux lectures des fichiers autorisés avec remontage RO entre les lectures, confirmation des hashes antérieurs lorsqu'ils existent. Tout nouveau défaut, conflit, variation, lecture impossible ou espace temporaire insuffisant bloque la réparation. Les protections batterie, SWAP, réservation et montages restent actives.
- Après validation, création exclusive de fichiers temporaires, synchronisation ciblée, relecture SHA-256 avec conseil de libération du cache, recontrôle de l'original puis remplacement et synchronisation. Les conformes restent intacts ; résidus éventuels conservés en cas d'interruption, aucune suppression automatique. Le renommage FAT32 n'est pas une garantie transactionnelle en cas de coupure électrique. Vérification finale intégrale après démontage/purge ciblée/remontage RO obligatoire.
- Bilan de réparation, empreintes et événements durables dans les rapports existants. Une réparation échouée ou interrompue n'est pas relancée en écriture dans la même chaîne. Aucun succès de déploiement sans intégrité validée ; démarrage réel et qualification du support restent distincts.
- 14 tests supplémentaires prévus, dont plan exact, maintien des fichiers conformes, refus sur modification, espace, instabilité, annulation et copie temporaire corrompue. Recette USB, FAT32, GTK et Polkit indispensable.

## 2.0.0-rc4-dev5

- Inventaire de la cible RO et vérification exhaustive tant que les écarts restent stables. Catégories disjointes en nombre et octets attendus ; extras et conflits d'arborescence séparés. Arrêt prudent au premier défaut de lecture, instabilité, déconnexion ou confirmation impossible. Limite de 16 conservée pour la reprise en écriture uniquement.
- Journal JSONL détaillé des anomalies et confirmations SHA-256, aperçu borné dans l'état, export append-only dans Journaux. Aucun changement de données ou de partition lors de cette vérification.
- Statuts indépendants de copie, intégrité, support et démarrage réel ; alerte de lecture antérieure non levée conservée dans les reprises liées. Le suivi global par support et la réparation dédiée restent au programme.
- 14 nouveaux tests moteur et 2 tests de rapports prévus ; tests matériels USB, GTK, Polkit et export réel indispensables.

## 2.0.0-rc4-dev4

- Qualification des divergences SHA-256 : seconde lecture source/cible, démontage/purge ciblée/remontage RO de la cible, empreintes et tailles lues, classification stable/instable/transitoire/E/S et journalisation durable du premier écart.
- Reprise : contrôle et plan en RO avant remontage RW, arrêt avant écriture sur anomalie non résolue ou limite de 16 divergences ; reprise liée en vérification RO après inhibition. Correction des divergences stables seulement dans le parcours de reprise explicitement demandé. Pas de réparation FAT32 ou formatage automatique.
- Bilan d'intégrité explicite et volume non validé. Vérification finale intégrale obligatoire ; inventaire exhaustif en cas d'échec et réparation dédiée reportés au prochain lot. 11 nouveaux tests attendus, recette USB/GTK/Polkit nécessaire.

## 2.0.0-rc4-dev3

- Contrôle FAT32 non destructif avant tout montage de reprise ou vérification : fsck.fat -n -v, partition démontée, accès exclusif en lecture seule, revalidation d’identité et protection batterie/annulation.
- Refus sur anomalie, contrôle impossible ou interruption. Aucun formatage, réparation ou changement global de cache. Journal complet dans le service, résultat/code/extrait borné dans le bilan et les rapports existants.
- 9 tests supplémentaires prévus (411 au total si la suite précédente est inchangée) ; recette physique, GTK et Polkit à réaliser. Le contrôle structurel ne valide pas les contenus.
- Cahier des charges complété par les corrections génériques issues de la recette DEV16, sans publier de données client.

## 2.0.0-rc4-dev2

- Contrôle destructif exhaustif du disque entier, distinct de F3 : sélection du disque démonté, saisie EFFACER, verrou exclusif, descripteur bloc O_DIRECT et identité BLKGETDISKSEQ, abandon des privilèges avant I/O.
- Écriture de motifs par adresse, synchronisation et relecture intégrale ; couverture et divergence exactes, arrêt coopératif et protection batterie, rapports automatiques et historique distinct. Pas de restauration, formatage ou f3probe.
- 19 tests supplémentaires (402 au total). Tests sur fichiers et simulations, recette physique et GTK à réaliser.

## 2.0.0-rc4-dev1

- Profil Intégrité F3 : `f3write`/`f3read` dans un volume USB vide, identité stable, montage unique, exécution sans root et verrou exclusif.
- Validation stricte des tailles et compteurs de secteurs, conservation des fichiers en cas d'échec ou arrêt, nettoyage ciblé en cas de conformité, rapports automatiques et historique F3 hors classement de débit.
- 19 tests supplémentaires (383 au total), dont 18 F3 et 1 historique. Dépendance Ubuntu `f3`. Recette réelle F3, GTK et USB non réalisée dans le conteneur. Pas de f3probe/f3fix. RC3 non promue en stable.

## 2.0.0-rc3-dev21

- Consolidation RC3 : contrôle SWAP pour toutes les reprises, contrôle supplémentaire des montages visibles et validation de l’identité de partition aux limites destructives. Refus des ISO dans les montages de la cible, y compris FUSE.
- Nouveau contrôle batterie après téléchargement et avant APT. Conservation des protections, archives, checkpoints et algorithmes existants.
- 11 nouveaux tests (364 au total). Audit ciblé et plan de recette `AUDIT_RC3.md`. Pas de validation matérielle ou de promotion STABLE.

## 2.0.0-rc3-dev20

- Historique comparatif local des créations, vérifications et benchmarks, filtres par type, modèle/série, port, format, ISO, version et méthode ; tableau triable et barres comparatives de mesures compatibles, détails copiables.
- Normalisation des débits en Mio/s, séparation des mesures logiques et bloc, latences des petits fichiers ; reprises, échecs et mesures incomplètes conservés hors classement. Lecture des anciens rapports, pas d'écriture sur les archives ni de nouveau test. Empreinte de machine locale pour les nouvelles mesures.
- 23 tests supplémentaires (353 au total). Recette GTK et archives réelles requise.

## 2.0.0-rc3-dev19

- Protection batterie indépendante de GTK : arrêt préventif sous 10 % hors secteur, y compris les tâches en pause ; contrôle avant nouvelle tâche et préparation destructive, préparation GPT/FAT32 engagée menée jusqu'au checkpoint durable.
- Synchronisation et démontage ciblés, état interrompu persistant, avertissement dans l'onglet et bilan, reprise explicite sans formatage si checkpoint valide. Pas d'éjection automatique pour faciliter la reprise. Seuil et alimentation visibles ; commande --power-status.
- Arrêt ciblé des benchmarks, blocage du lancement APT sous le seuil. 22 tests supplémentaires (330 au total), recette matérielle requise.

## 2.0.0-rc3-dev18

- Suppression du dialogue automatique de reprise au démarrage ; chaque interruption est présentée dans son onglet, même sans checkpoint exploitable.
- Regroupement des tentatives liées par previous_job : reprise dans le même onglet, commandes et graphique ciblant le nouveau service. Conservation des historiques, montages à nettoyer et états ambigus ; aucun changement du moteur de copie/reprise.
- 11 tests supplémentaires (308 au total). Recette GTK/USB requise.

## 2.0.0-rc3-dev17

- Profil de référence : 2 000 petits fichiers de quatre tailles, fsync par fichier, relecture SHA-256, débits et fichiers/s, latences applicatives moyenne/P50/P95/P99/max.
- Profil prolongé de 3 Gio avec les protections et la méthode du benchmark séquentiel existant.
- Lecture directe si possible, repli explicite sans masquer les erreurs E/S. Inventaire des fichiers temporaires, nettoyage non récursif, annulation et refus en cas de modification du support ; archivage automatique par profil et version.
- 17 tests supplémentaires (297 au total). Recette GTK/USB requise.

## 2.0.0-rc3-dev16

- Sélecteur direct de volumes pour création, reprise, vérification et benchmark ; actualisation, identification disque/partition et confirmation d’effacement du disque entier. Plus de sélecteur de dossier racine.
- Volumes montés ou non et disques sans partition pour la création ; EFI FAT32 existante pour la reprise/vérification ; benchmark uniquement sur montage accessible en écriture. Revalidation de l’instance disque et de la partition, exclusion des supports réservés, contrôle SWAP privilégié. Compatibilité des anciens checkpoints.
- 11 tests supplémentaires (280 au total). Recette GTK/USB requise.

## 2.0.0-rc3-dev15

- Les annulations volontaires suivent le cycle des onglets terminés : fermeture après absence confirmée du support, pas de restauration automatique au lancement, sauf montage résiduel ou nettoyage incomplet.
- Reprise explicite d'une ancienne annulation depuis Nouvelle tâche, sans réaffichage automatique et sans changement des contrôles privilégiés. Rapports, journaux et checkpoints conservés.
- 4 tests supplémentaires (269 au total). Recette GTK/USB requise.

## 2.0.0-rc3-dev14

- Annulation volontaire : finalisation coopérative, synchronisation ciblée du montage en écriture de Mahal, démontage normal puis tentative de retrait sécurisé automatique du disque réservé, même pendant une autre création.
- Résultat d'annulation distinct de l'éjection, checkpoints et rapports préservés. Refus de l'éjection automatique en cas d'interruption externe, erreur de synchronisation ou de démontage. Aucune autorisation sans confirmation UDisks2.
- 12 tests supplémentaires (265 au total) ; recette matérielle/GTK requise.

## 2.0.0-rc3-dev13

- Fermeture des onglets terminaux après absence logique confirmée pendant six secondes, sans restauration des anciennes tâches terminées au démarrage ; préservation des reprises et nettoyages nécessaires.
- Refus de capacité explicite en rouge et gras, disponible/requis/manque, rapport conservé. Tentative automatique d'éjection ciblée après un refus de capacité, même pendant une autre création ; aucun démontage forcé, statut d'erreur conservé, pas d'éjection automatique des erreurs génériques.
- Bandeau persistant des deux derniers onglets fermés pendant la session. Une disparition logique ne suffit jamais à autoriser le retrait. 12 tests supplémentaires (253 au total), recette matérielle et GTK nécessaire.

## 2.0.0-rc3-dev12

- Suivi individuel par onglet : phase, temps observé, pauses, compteurs de copie/reprise/vérification et débits logiques. Estimation lissée uniquement de la phase mesurable ; invalidation lors des pauses, synchronisations et lacunes.
- Graphique non modal de lecture/écriture bloc, historique glissant de cinq minutes depuis les journaux JSONL existants, sans interpolation des mesures indisponibles. Aucune écriture sur les supports par le graphique.
- 17 tests supplémentaires (241 au total), liaisons GTK Cairo ajoutées. Recette matérielle/GTK requise ; aucun changement du moteur de copie ni des seuils d'ordonnancement.

## 2.0.0-rc3-dev11
- Isolation des tests loop de la table des montages réelle ; test supplémentaire du partage d’un loop créé par une tâche.

- Deux tâches indépendantes, registre de réservations par disque, contrôle des dépendances de stockage, onglets et commandes par identifiant.
- Ordonnanceur mémoire coopératif avec priorité explicite, hystérésis, acquittement après synchronisation, temps de pause et protection critique.
- Exclusion globale des mises à jour, des benchmarks et de l'éjection manuelle ; éjection automatique indépendante. Conservation des checkpoints et des documents, aucune purge globale.
- 21 tests supplémentaires (224 au total). Recette à deux supports sauvegardés requise. Aide contextuelle ⓘ reportée à RC5 (priorité 2).

## 2.0.0-rc3-dev10

- Contrôle final des montages de tâche, démontage normal et suppression limitée aux répertoires vides ; refus des montages imbriqués, superposés ou résiduels.
- Observation du loop associé à l’ISO avant/après montage et contrôle de sa libération après démontage ; aucun détachement forcé, protection des associations préexistantes ou ambiguës.
- Nettoyage limité aux résidus atomiques internes conformes après arrêt du collecteur ; préservation des checkpoints, journaux, données utilisateur et historiques. Résultat distinct dans le bilan technique, sans purge globale de RAM/SWAP.
- 16 tests supplémentaires (203 au total). Cahier des charges : créations simultanées et onglet par clé passent en priorité 1 pour le prochain lot ; pas encore disponibles dans cette version.

## 2.0.0-rc3-dev9

- Contrôle explicite de la capacité avant écriture : volume logique, marge FAT/GPT renforcée, refus avant formatage et espace libre réel après formatage.
- Surveillance du disque USB entier dans le service indépendant : mesures bloc par seconde, débit, requêtes/s, latences, occupation, phases et pauses ; revalidation de l'identité et couverture explicite.
- Suivi filtré du journal noyau, alertes informatives d'inactivité ; mesures et événements archivés automatiquement en JSONL, résumé TXT/JSON et accès au bilan.
- 24 tests supplémentaires (187 au total). Aucun changement du moteur de copie, du cache global ou des paramètres noyau. Recette matérielle/GTK requise.

## 2.0.0-rc3-dev8

- Bilan de création/reprise/vérification : identité, empreinte ISO, volumes exacts, chronométrage monotone par phase et temps des synchronisations inclus dans la copie.
- Statistiques de reprise et anomalies observées, débits logiques distincts des mesures bloc, cumul des tentatives liées avec couverture explicite.
- Résumé automatique, bouton de bilan copiable, rapports texte et JSON continus ; anciennes tâches et points de reprise préservés.
- 12 tests supplémentaires (163 au total). Recette matérielle et GTK nécessaire.

## 2.0.0-rc3-dev7

- Parcours explicite au démarrage : aucune version ou réseau indisponible = utilisation de la version installée ; proposition avec choix « Utiliser la version installée » ou « Télécharger et installer ».
- Recherche asynchrone avec échéance UI de 12 s, rejet des réponses tardives ; nouvelles opérations bloquées pendant le contrôle initial, le choix et l’installation. Suivi d’une tâche existante et reprise préservés.
- Contrôle dpkg après installation, redémarrage de la version attendue, retour à la version précédente si toujours installée ; fermeture en cas d’état incohérent du paquet.
- 9 tests supplémentaires, 151 au total. Recette réelle GTK/Polkit/APT à effectuer.

## 2.0.0-rc3-dev6

- Retrait sécurisé UDisks2 après réussite des créations, reprises et vérifications ; état distinct du résultat de copie, du contrôle SHA-256 et du boot.
- Éjection manuelle sous Polkit, verrou commun et contrôle des instances USB ; refus des lecteurs partagés, occupés, non pris en charge ou ambigus.
- Vérification autonome après démontage et purge des buffers de la partition ; méthode et limites de cache explicites.
- Création automatique des dossiers Benchmarks et Historique ; index par opération, conservation des anciens documents et copie du journal affiché.
- 24 nouveaux tests, 142 au total. Recette réelle UDisks2, GTK et Polkit à effectuer.

## 2.0.0-rc3-dev5

- Rapports texte et JSON et journaux automatiques dans Documents/Mahal, nommage normalisé et bouton d'ouverture.
- Export de la création/reprise pendant le service, sans privilèges ; rattrapage des tâches interrompues et historique système conservé.
- Diagnostic, test des ports et benchmark : enregistrement automatique sans dialogue de destination, rapports d'erreur et d'interruption.
- Cahier des charges V2 ajouté ; 16 nouveaux tests, 118 tests au total. Recette matérielle et GTK à effectuer.

## 2.0.0-rc3-dev4

- Benchmark séquentiel : fichier temporaire exclusif de 64 Mio à 2 Gio, synchronisation par lots, relecture O_DIRECT si possible, comparaison SHA-256, nettoyage contrôlé.
- Rapport JSON local, identification du support et de la liaison négociée, débit applicatif lecture/écriture et temps de synchronisation.
- Superviseur Polkit sous verrou commun ; abandon des privilèges avant accès au volume ; annulation coopérative.
- 21 nouveaux tests (3 superviseur, 18 benchmark) ; 81 tests historiques conservés. Recette sur USB physique à effectuer.

## 2.0.0-rc3-dev3

- Bouton Tester les ports USB : détection guidée du prochain branchement, sélection manuelle et comparaison avec une clé de référence.
- Vitesse négociée, inventaire des ports logiques y compris inoccupés, liens pairs USB 2/SuperSpeed lorsque le noyau les expose.
- Cartographie nommée par l'utilisateur et historique JSON local par machine. Aucune écriture sur les supports USB.
- 17 tests supplémentaires, 64 tests historiques conservés. Benchmark reporté au lot suivant.

## 2.0.0-rc3-dev2

- Vérification automatique des releases GitHub au démarrage, hors thread GTK.
- Sélecteur DEV/STABLE persistant, contrôle manuel, aucun retour de version automatique.
- Installation après confirmation et autorisation Polkit, sous le verrou du moteur USB.
- Téléchargement HTTPS depuis le dépôt officiel, vérification SHA-256, taille et métadonnées Debian, installation APT et redémarrage.
- 21 nouveaux tests (4 verrou et 17 mise à jour) ; 43 tests historiques conservés.
- Signature indépendante et recette réelle GTK/Polkit/APT à effectuer ; benchmark repoussé au lot suivant.

## 2.0.0-rc3-dev1

- Diagnostic USB en lecture seule, module indépendant du moteur RC2.
- Vitesse négociée sysfs, topologie, partitions, montages, cache bloc, journal accessible.
- Rapports JSON locaux et commandes de diagnostic.
- 15 nouveaux tests unitaires ; 28 tests moteur conservés.
- Benchmark et historique comparatif reportés au lot suivant du chantier RC3.

# Historique des versions

## 2.0.0-rc2 — Première préversion Mahal

- Reprise du moteur RC2 de création de supports Windows/SCCM UEFI.
- Contrôle préalable de l'ISO et du contenu WinPE, copie, reprise et vérification SHA-256.
- Service systemd indépendant, suivi de la mémoire, journal et reprise persistante.
- Packaging Debian, lanceur Ubuntu/MATE et icône provisoire.
- Conservation du magasin de tâches historique pour éviter une rupture de reprise.

Restent à valider : essais matériels, installation et authentification Polkit sur Ubuntu MATE.
Restent à développer : diagnostic USB général, benchmark, écran d'accueil et mise à jour automatique.
