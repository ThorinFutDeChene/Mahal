# Mahal V2 — Cahier des charges consolidé

**Éditeur :** Thorinux Systems  
**Projet :** `ThorinFutDeChene/Mahal` (public, GPL-3.0-only)  
**Révision :** 2 décembre 2026 — retour de recette n° 001 et exigences complémentaires  
**Référence de développement :** `2.0.0-rc3-dev21` (consolidation sur la base de la DEV20 publiée).

Ce document complète le cahier des charges existant et rassemble les chantiers de la conversation et du retour de recette n° 001. Les éléments marqués « à développer » ne sont pas inclus dans le lot DEV21. Les validations logicielles ne remplacent pas la recette matérielle.

## 1. Contraintes permanentes

- Logiciel libre, code public ; paquets Debian `.deb` ; installation `/opt/mahal/`, lanceur `/usr/bin/mahal`, fichier `.desktop`, icône Ubuntu et prise en charge d'Ubuntu MATE.
- `main` réservé aux versions stables ; `dev` aux développements ; releases DEV et STABLE distinctes et sans rétrogradation automatique. Contrôle des mises à jour au démarrage, hors connexion non bloquante, confirmation et Polkit, contrôle SHA-256 et métadonnées du paquet, redémarrage après installation. Blocage des installations pendant une tâche USB. Signature indépendante à intégrer avant toute installation sans supervision.
- Interface graphique non privilégiée. Service système indépendant pour chaque opération privilégiée. Jusqu’à la DEV10 : verrou commun entre créations, reprises, vérifications, benchmarks et mises à jour. Évolution prioritaire : exclusion par disque et verrou global des mises à jour, selon la section suivante.
- Conserver le moteur Windows/SCCM GPT/EFI/FAT32 UEFI x86-64, le contrôle préalable de l'ISO et de WinPE, la vérification SHA-256 fichier par fichier, la reprise sans reformatage, la détection des interruptions, la pause et l'annulation, la protection mémoire et les journaux.
- Ne pas modifier automatiquement le SWAP, les paramètres globaux du cache ou les limites natives des requêtes USB (`max_sectors_kb`). Toute optimisation du moteur doit être justifiée par une mesure comparative.
- Préserver les données de l'utilisateur, les checkpoints et les anciens rapports lors des mises à jour, désinstallations et nettoyages. Les données utilisateur ne doivent jamais servir de source d'autorité pour une opération privilégiée.
- Toute opération destructive exige identification fiable de la cible, protection des disques système et confirmation explicite.
- Chaque lot DEV doit être testé et livré sans écraser une release existante ni promouvoir une version STABLE non validée.

### Parcours de démarrage et mise à jour — priorité 1

- À chaque démarrage, vérifier les mises à jour du canal sélectionné. Sans nouvelle version ou sans accès réseau/GitHub, utiliser la version installée. Une recherche initiale limitée à 12 secondes dans l’interface évite une attente indéfinie ; ignorer les réponses tardives.
- Si une nouvelle version est trouvée, proposer deux choix explicites : « Utiliser la version installée » (pas de téléchargement ni installation) ou « Télécharger et installer ». En cas d’acceptation, contrôler le paquet, installer avec APT après autorisation Polkit, fermer proprement et redémarrer automatiquement Mahal.
- Ne pas autoriser de nouvelles opérations pendant le contrôle initial, la décision ou l’installation. La surveillance et le contrôle d’une tâche existante ainsi que sa reprise restent prioritaires ; l’installation d’une mise à jour est interdite tant qu’une tâche USB est active. Une mise à jour refusée peut être relancée manuellement.
- En cas d’annulation ou d’échec de la mise à jour, vérifier le statut dpkg. Utiliser l’ancienne version seulement si elle est toujours installée ; redémarrer si la version attendue est installée ; en cas d’état incomplet ou indéterminé, fermer avec un avertissement plutôt que lancer des opérations USB avec du code incohérent.
- Recette : tester les quatre cas, la réponse réseau tardive, l’annulation de Polkit, un échec APT et une opération active. Vérifier la préservation des points de reprise et rapports.

**État DEV7 :** parcours et tests automatisés intégrés ; recette GTK/Polkit/APT réelle nécessaire.

### Nettoyage des ressources de fin de tâche — priorité 1

- Contrôle systématique après création, reprise, vérification, échec ou annulation : montages de la tâche, arrêt de son collecteur, répertoires temporaires vides, association loop à l’ISO et libération normale après démontage.
- Suppression uniquement des résidus temporaires propres à la tâche et identifiés dans son répertoire protégé ; aucune suppression récursive d’un montage, aucun détachement forcé d’un loop, aucun effacement des checkpoints, ISO, documents ou fichiers inconnus. Un loop préexistant ou partagé doit rester disponible pour ses autres utilisateurs.
- Bilan final avec état distinct du nettoyage, des fichiers vérifiés et du retrait sécurisé. En cas d’incertitude ou d’erreur, expliciter les ressources restantes et ne pas annoncer un nettoyage intégral.
- Maintenir les synchronisations et les indications ciblées au noyau. Ne jamais vider globalement le cache RAM ou le SWAP. Les résultats des demandes de libération mémoire restent dépendants du noyau.

**État DEV10 :** contrôle ciblé et tests automatisés intégrés ; observation réelle des loops et des montages à valider.

### Créations simultanées, un onglet par clé — priorité 1 (prochain lot DEV11)

**Objectif :** pouvoir lancer plusieurs créations indépendantes sans attendre la fin de la précédente, y compris depuis la même image ISO ; pouvoir suivre chaque clé individuellement dans une seule fenêtre Mahal. Cette fonctionnalité doit être développée avant les graphiques et les benchmarks supplémentaires.

**Interface et cycle de vie :**

- Un bouton « Nouvelle création » ouvre un nouvel onglet de préparation. Chaque onglet permet sa propre sélection ISO et USB et ses propres contrôles de capacité et confirmations destructrices. Le lancement d’une tâche n’empêche pas d’ouvrir un autre onglet et de lancer une autre clé admissible.
- Un onglet par clé/tâche en cours, libellé par modèle, capacité et identifiant distinctif ; état (préparation, copie, pause, vérification, synchronisation, éjection, terminé, erreur) et progression individuels. Les clés déjà réservées ne sont pas sélectionnables ailleurs.
- Dans chaque onglet : pause/reprise, annulation, journal, bilan et éjection ciblés. Fermer un onglet de suivi ou la fenêtre ne doit ni annuler ni arrêter silencieusement le service ; pouvoir retrouver les onglets actifs au prochain lancement. Un nouvel onglet n’efface pas le résultat de la tâche précédente.
- Les rapports, journaux, télémétrie, checkpoints et commandes de reprise restent indépendants et sont associés à l’identifiant unique de la tâche, sans dialogue de destination. Après panne ou redémarrage, présenter chaque tâche interrompue ; vérifier son identité avant reprise, sans reformater automatiquement.

**Architecture et sécurité :**

- Faire évoluer `active.json`, `latest`, le contrôle des services et le verrou commun vers un registre protégé multi-tâches et des réservations par disque physique entier (pas par partition, nom `/dev/sdX` ou numéro de série seul). Revalidation de l’instance noyau et de l’identité autour des écritures. Réservations atomiques entre instances de Mahal et entre utilisateurs, conservées jusqu’à l’arrêt confirmé du service et la finalisation. Refuser les identités ambiguës et les états inconnus. Préserver la lecture et la reprise des tâches des anciennes versions ; refuser le parallélisme en présence d’un service historique actif tant que sa compatibilité n’est pas établie.
- Conserver une exclusion système pour les mises à jour : aucun téléchargement/install accepté pendant une tâche active lorsque le parcours le bloque, aucune installation pendant une opération USB, une finalisation ou une réservation non résolue. Les opérations benchmark, F3 et éjection doivent respecter les réservations ; conserver l’exclusion globale pour les modules qui ne sont pas encore compatibles.
- Contrôler les dépendances croisées : ne pas formater un disque utilisé comme source ISO, volume de rapports, support d’une autre tâche ou périphérique partagé ; revérifier les descendants et empêcher toute éjection affectant une autre clé, même via un hub ou un lecteur multi-unités.
- Chaque tâche possède son propre montage et service, et son suivi d’E/S. La lecture simultanée d’une même ISO est permise si les montages/loops partagés sont gérés sans destruction ; la DEV10 ne sait pas encore distinguer tous les loops concurrents. Ne jamais détacher un loop utilisé par une autre tâche ni nettoyer ses ressources. Si un support est déconnecté, ne mettre en échec que la tâche affectée.
- Limiter la charge agrégée CPU/RAM/E/S. Proposition initiale à valider en recette : deux créations simultanées, limite paramétrable après validation matérielle ; prise en compte de la RAM, du swap, de la pression mémoire et des contrôleurs USB partagés. Les protections mémoire individuelles restent nécessaires ; ajouter une supervision collective et prévenir les pauses simultanées incohérentes. Le débit partagé du contrôleur peut diminuer, sans conclure à une anomalie.

**Ordonnancement intelligent de la mémoire — exigence prioritaire DEV11 :**

- Un ordonnanceur commun à tous les services Mahal arbitre les admissions, les pauses et les reprises selon la RAM disponible (`MemAvailable`), la pression mémoire (PSI), le swap disponible lorsqu’il existe et la consommation des services (cgroups v2). La limite de parallélisme n’est qu’un plafond : le nombre de tâches effectivement actives peut être réduit dynamiquement à une seule si nécessaire. Les protections individuelles restent actives en dernier recours.
- Si la mémoire devient insuffisante pour continuer plusieurs créations en sécurité, l’ordonnanceur peut demander la pause d’une ou plusieurs tâches afin de poursuivre une autre tâche lorsque les ressources le permettent. Préférer une tâche explicitement marquée prioritaire ; à priorité égale, favoriser la plus ancienne tâche admissible, en tenant compte des phases de finalisation sûres et de la durée d’attente afin d’éviter la famine. Prévoir une commande « Prioritaire » dans chaque onglet ; aucune priorité ne permet de contourner un contrôle de sécurité.
- La pause est coopérative : arrêt aux points sûrs, synchronisation des écritures nécessaires, persistance du point de reprise et limitation des nouvelles allocations. Ne jamais suspendre arbitrairement un partitionnement, un formatage, une synchronisation, un démontage ou une éjection. Ne pas utiliser un gel brutal du processus comme mécanisme normal de pause. Une tâche conserve sa réservation de disque, même en pause.
- Une pause ne garantit pas la récupération de RAM : contrôler les ressources réellement libérées avant d’admettre ou d’accélérer une autre tâche. Si le budget reste insuffisant, suspendre les nouvelles admissions et attendre ; conserver les protections d’urgence existantes. Ne pas vider globalement les caches, modifier le swap ou forcer l’arrêt d’un service pour satisfaire une priorité.
- Prévoir des seuils distincts de pause et de reprise, une période de stabilité et une fréquence de réévaluation bornée pour éviter les oscillations. Reprendre automatiquement les tâches mises en pause par l’ordonnanceur lorsque la mémoire le permet, sans reformater ni relancer la copie depuis zéro ; ne jamais reprendre automatiquement une pause manuelle. Les pauses de planification normales ne doivent pas déclencher le délai d’abandon des pauses d’urgence pour pression mémoire persistante ; les protections d’urgence restent applicables.
- Les états « En cours », « Pause manuelle », « Pause automatique — protection mémoire », « En attente de ressources », « Prioritaire » (attribut de priorité) et « Reprise automatique » doivent être lisibles par onglet. Le motif, les mesures disponibles, les décisions et la durée des pauses sont journalisés dans les rapports propres à chaque tâche. Distinguer durée active, durée en attente et temps total.
- L’ordonnanceur fonctionne indépendamment de la fenêtre GTK ; conserver l’état de planification dans un registre système protégé, restaurer les tâches de manière sûre après interruption, sans réactiver les pauses manuelles ni ignorer les verrous et les contrôles d’identité. Si les mesures ou l’ordonnanceur sont indisponibles, interdire les nouvelles admissions concurrentes et revenir à un comportement conservateur.
- Recette complémentaire : deux tâches sous pression mémoire simulée et réelle, sélection d’une priorité, confirmation que l’autre tâche est mise en pause sans perte de données, reprise automatique après retour à des conditions stables, absence de reprise des pauses manuelles, absence de gel pendant une phase critique, absence de reprise prématurée si la RAM n’a pas été libérée, absence d’oscillations, continuité lorsque GTK est fermé et refus des mises à jour tant que des tâches sont actives ou en pause.

**Recette obligatoire :** deux clés sur la même ISO, deux clés sur des ISO différentes, lancement concurrent sur une même clé refusé, changements de noms de périphériques, retrait imprévu de l’une pendant que l’autre continue, pause/annulation/éjection ciblées, fermeture/réouverture de la fenêtre, interruption et reprise de plusieurs tâches, conservation de tous les journaux, pression mémoire agrégée, blocage des mises à jour et nettoyage indépendant. Les tests simulés ne remplacent pas une recette avec deux supports sauvegardés.

**État DEV11 (première implémentation à valider) :** registre système atomique, maximum fixe de deux tâches dans une même session, refus des conflits disque et périphérique USB physique, onglets par tâche, actions par identifiant, services et rapports indépendants. Les commandes de suivi sont communes visuellement mais ciblent exclusivement l’onglet sélectionné. Les tâches actives et les tâches récentes récupérables sont retrouvées au lancement. Les sources ISO et Documents doivent être sur un stockage bloc local non USB vérifiable pour le parallélisme. Le verrou exclusif global demeure pour les benchmarks, les mises à jour et l’éjection manuelle ; l’éjection automatique de chaque création reste indépendante. Pas de rétrogradation manuelle pendant une tâche.

Ordonnanceur coopératif : seuils initiaux de RAM 512 Mio (critique), récupération critique 768 Mio, parallélisme limité sous 1,5 Gio, retour au parallélisme normal à partir de 2 Gio avec stabilité 6 s ; PSI full avg10 3 % (limitation), 10 % (critique), retour à 1 % (normal). Priorité explicite ou tâche admissible la plus ancienne. Acquittement après synchronisation et réservation de l'autorisation de reprise sous verrou. Arrêt propre après 120 s de pause critique persistante. SWAP affiché, consommation cgroup relevée au moment des pauses si disponible ; aucun réglage global. Les seuils restent à calibrer sur matériel. Le réglage du plafond, la politique anti-famine avancée, l'arbitrage tenant compte de la consommation de chaque service, et l'éjection manuelle parallèle restent à développer. La pause manuelle ne s'applique pas au partitionnement/formatage ; elle n'est pas réactivée automatiquement. Aucun test matériel ni GTK dans l'environnement de construction.

## 2. Référence de recette

Le retour de recette n° 001 décrit une création Windows/SCCM entièrement dans Mahal : 793 fichiers copiés et vérifiés, volume logique annoncé 1,73 Gio, préparation 10 s, copie et synchronisation 160 s, vérification et démontage 20 s, total 190 s. Le débit logique de copie représente environ 77 % du débit de référence d'écriture séquentielle. Aucun défaut majeur du moteur n'est établi. La validation UEFI/Secure Boot reste à faire. Les mesures externes nulles ne permettent pas de conclure à un défaut USB.

Ne pas publier les identifiants matériels, les chemins locaux ou les noms d'images professionnelles contenus dans les rapports de recette.

## 3. Archivage automatique — priorité 1

État DEV6 : les quatre répertoires, exports TXT/JSON/LOG, bouton d'ouverture, export périodique du service sans root, rattrapage des états interrompus, index Historique et copie du journal affiché sont intégrés. Recette matérielle à effectuer.

Arborescence à atteindre, sous le dossier Documents configuré via XDG :

```text
Documents/Mahal/
├── Rapports/
├── Journaux/
├── Benchmarks/
└── Historique/
```

- Création automatique dès le lancement ; aucun dialogue de destination ou de confirmation d'enregistrement. Un export manuel facultatif peut proposer une destination.
- Journal distinct par opération, alimenté en cours de tâche ; rapport TXT UTF-8 et données structurées JSON.
- Noms déterministes avec date, heure, type, modèle USB, ISO ou `sans-ISO` et identifiant unique. Noms assainis et bornés.
- Conservation des opérations réussies, échouées, interrompues, annulées et reprises ; lien entre tentatives.
- Ajouter copie dans le presse-papiers au journal intégré, accès direct au journal de la dernière tâche, rangement des résultats de benchmark et index d'historique lisible.
- Maintenir les anciennes données lisibles et éviter les doublons lors des réexports ; pas de purge automatique. Nettoyer une tâche ne supprime pas ses documents.
- Exports sous les droits de l'utilisateur uniquement ; si Documents est indisponible, signaler l'erreur et conserver l'état source pour rattrapage.
- État utilisateur dans `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`), paramètres dans `$XDG_CONFIG_HOME/mahal`. Les checkpoints privilégiés restent dans `/var/lib/thorinux-cle-usb-v2/` tant qu'une migration protégée et compatible n'a pas été validée.

## 4. Retrait sécurisé — priorité 1

Distinguer le **résultat de l'opération**, l'**intégrité du média**, l'**état d'éjection** et la **validation d'amorçage**. Un statut `success` ou un débit nul ne suffisent jamais à autoriser un retrait.

### Finalisation automatique des créations, reprises et vérifications

1. Maintenir le verrou d'exclusion pendant la finalisation et bloquer toute nouvelle opération de Mahal sur la cible.
2. Revalider le support physique (identité USB, série si disponible, topologie, taille, identifiant d'instance, périphérique bloc et partitions). En cas de doute, arrêter la finalisation sans agir sur un autre disque.
3. Vérifier la fin des écritures et des synchronisations, la fermeture des descripteurs du service et l'absence de tâche USB concurrente. Pour les vérifications, terminer la lecture et le contrôle de l'intégrité.
4. Démonter normalement les volumes concernés ; vérifier l'absence de montage résiduel, remontage automatique, swap actif, dépendance bloc ou utilisation qui empêche le retrait. Ne pas forcer un démontage ni utiliser de démontage paresseux. Refuser si les contrôles requis sont impossibles ou si un volume tiers reste occupé.
5. Utiliser l'éjection / mise hors service prise en charge par UDisks2 pour le périphérique physique validé, sous autorisation appropriée. Refuser toute action ambiguë ou susceptible d'affecter un autre support actif (notamment périphériques à plusieurs unités logiques). Ne pas désactiver manuellement un hub partagé. Confirmer le résultat du service système et l'état attendu de la cible ; un périphérique disparu avant confirmation n'est pas une éjection réussie.
6. Journaliser les contrôles, leur résultat et l'heure ; afficher le message vert uniquement lorsque le retrait sûr a été confirmé. Si l'interface était fermée, présenter le résultat au retour, en distinguant un résultat historique d'un support actuellement connecté. Une reconnexion invalide l'autorisation précédente.

### Messages et comportements

- En cours : « Opération en cours — ne retirez pas la clé USB. »
- Finalisation : « Synchronisation et éjection en cours — ne retirez pas la clé USB. »
- Retrait confirmé : « Vous pouvez retirer la clé USB en toute sécurité. »
- Retrait non confirmé : « Ne retirez pas la clé USB — éjection non confirmée. » Indiquer la cause et proposer de réessayer après résolution, sans force.
- Échec ou annulation : conserver le statut de la tâche et les points de reprise. Si une éjection sûre a ensuite réellement réussi, afficher séparément le droit de retirer le support et le fait que l'opération n'a pas réussi.
- Déconnexion imprévue : journaliser l'interruption et ne jamais afficher rétroactivement une autorisation de retrait.
- Les diagnostics et tests de ports sont non destructifs. Ils ne doivent pas éjecter automatiquement un support que l'utilisateur consulte. Pour déplacer une clé lors d'une cartographie, proposer un bouton d'éjection explicite lorsque la cible est identifiable et que les contrôles réussissent. Même principe à la fin d'un benchmark ; conserver la possibilité de poursuivre d'autres tests. Ne jamais afficher un retrait autorisé pour un volume encore monté.
- Si l'éjection sûre n'est pas confirmable sur une configuration, indiquer l'échec ou la limitation ; ne pas assimiler un simple démontage à une éjection confirmée.

### Recette spécifique

Tester une réussite, un démontage occupé, un remontage automatique, une erreur de synchronisation, une déconnexion imprévue, un changement d'identité du disque, un refus Polkit, un périphérique multi-unités, une tâche concurrente, l'annulation et la fermeture de l'interface. Tester aussi le refus d'une éjection non prise en charge, et la reconnexion après une éjection confirmée.

**État DEV6 :** contrôle et mise hors service UDisks2 après réussite, retrait manuel avec verrou et Polkit, contrôle de disparition et avertissements intégrés. La vérification autonome inclut maintenant la purge des buffers de la partition après démontage. Les essais physiques restent indispensables. Aucune autorisation de retrait n'est valable pour une nouvelle connexion ; certains lecteurs composites ou non pris en charge sont volontairement refusés.

## 5. Bilan final et chronométrage — priorité 1

Afficher dans l'interface et les rapports :

- Début et fin (horodatage civil), version Mahal, noyau, BIOS si disponible.
- Nom, taille et SHA-256 de l'ISO ; volume logique à copier.
- Fabricant, modèle, numéro de série, capacité annoncée, VID/PID, port et topologie, vitesse négociée, système de fichiers.
- Durées monotones distinctes : analyse ISO, contrôle WinPE, partitionnement/formatage, copie, synchronisations périodiques et finales, vérification, démontage/éjection et total. Clarifier les durées incluses dans d'autres durées pour éviter le double comptage. Séparer tentative courante et cumul des reprises.
- Octets exacts et nombres de fichiers attendus, copiés, conservés, vérifiés, manquants, divergents et supplémentaires selon le mode. Quantité recopiée et déjà présente en reprise.
- Débit logique moyen de copie (synchronisation comprise) ; débit de vérification clairement identifié, non assimilé à un débit physique USB ; méthode de lecture et limites du cache.
- Résultat explicite, avertissements, erreurs, état de démontage et d'éjection, « Démarrage UEFI à tester » jusqu'à validation réelle. Une donnée indisponible ne doit pas être remplacée par une valeur zéro fictive.
- Ne pas déduire les mesures officielles des seules valeurs arrondies dans les journaux.

### Contrôle de capacité avant écriture (obligatoire)

- Contrôler le contenu exact de l'ISO montée en lecture seule, pas uniquement la taille du conteneur ISO. Calculer et enregistrer capacité annoncée, taille ISO, volume logique, marge FAT/GPT et capacité requise estimée. Refuser avant partitionnement/formatage si insuffisante, puis contrôler l'espace libre réellement disponible après formatage et avant copie. Aucune certification de la capacité physique avant F3 ; une estimation conservatrice peut refuser un support très proche de sa limite.
- RC3-dev9 : contrôle journalisé et enregistré dans le bilan, marge historique conservée et augmentée pour les grandes capacités ; test de non-régression simulant le refus avant toute commande destructive.

## 6. Surveillance USB intégrée — priorité 1

Étendre le diagnostic existant à la création, à la reprise et à la vérification, indépendamment de la fenêtre graphique.

- Capturer l'identité stable de la cible et la vitesse négociée au lancement, après partitionnement et aux changements pertinents. Distinguer une liaison à 480 Mbit/s d'un port exclusivement USB 2.0 ; avertir si un périphérique connu SuperSpeed négocie une liaison plus lente.
- Échantillonner environ chaque seconde les compteurs bloc du disque physique (`sysfs` ou `/proc/diskstats`), en gérant les remises à zéro, les changements d'identité et les intervalles réels.
- Enregistrer lecture/écriture au niveau bloc, requêtes/s, latences moyennes observables, occupation, volumes cumulés, moyennes et maxima par phase. Distinguer copie logique, cache et activité bloc ; celle-ci ne prouve pas à elle seule une persistance physique dans la flash.
- Journaliser les événements noyau pertinents pour la période et le support : erreurs E/S, resets, déconnexions, événements xHCI et FAT32. Signaler les limites d'association et d'accès aux journaux.
- Détecter l'inactivité prolongée et distinguer calcul, cache, pause, attente et synchronisation. Alerter sans tuer automatiquement une tâche pour un débit nul.
- En l'absence de mesure fiable, afficher « mesure indisponible ». Ne modifier ni les paramètres natifs du noyau ni le SWAP.
- RC3-dev9 : relevés bloc du disque entier à environ 1 s dans le service, contrôle `diskseq` avant/après, suivi journalctl filtré, séries JSONL exportées automatiquement et résumé dans le bilan. Sans identité démontrable ou après discontinuité, mesure indisponible ; couverture explicite. Les synchronisations et les pauses sont isolées lorsqu’elles sont échantillonnées ; les intervalles traversant les changements de phase ne sont pas attribués arbitrairement. Les graphiques et la validation physique restent à réaliser.

## 7. Intégrité — priorité 1

- Conserver la vérification SHA-256 fichier par fichier, le contrôle de l'arborescence et la protection du mode reprise. Les fichiers valides ne sont pas recopiés.
- La création et la reprise utilisent déjà synchronisation, démontage, `blockdev --flushbufs` et remontage en lecture seule avant la vérification. Documenter les contrôles effectivement réussis ; renforcer la relecture depuis le support lorsque nécessaire, avec méthode et limites explicites. Ne pas vider globalement les caches.
- Le mode vérification autonome doit aussi documenter sa méthode de lecture, sans écrire sur le contenu.
- Aucune réussite complète si fichier manquant, divergent, supplémentaire non attendu, erreur de synchronisation ou démontage. Conserver un état de reprise pertinent.
- Contrôler l'empreinte officielle de l'image si disponible, sans confondre authenticité de l'ISO, intégrité des fichiers et validation de l'amorçage.

## 8. Ergonomie et progression — priorité 2

- Conserver les étapes préparation, copie/reprise, vérification ; rendre synchronisation, démontage et éjection visibles.
- Afficher phase active, temps écoulé, octets traités, fichiers traités/total, débit instantané et moyen adapté à la phase.
- Calculer une estimation lissée et réévaluée ; « estimation indisponible » si non fiable. Le bilan global n'atteint pas 100 % avant l'achèvement des contrôles et du démontage. Ne pas masquer les échecs de finalisation.
- Ajouter un graphique simple lecture/écriture dans le diagnostic et une présentation finale lisible.
- DEV12 : estimation lissée par phase mesurable, hors pauses, invalidée lors des changements de phase, synchronisations et lacunes. Graphique non modal par onglet, lecture et écriture bloc, historique visible de cinq minutes, sans interpolation des lacunes. Les archives conservent les relevés complets. Recette matérielle et GTK à effectuer.
- Refonte ultérieure : Accueil, Forge, Diagnostic, Benchmark, Intégrité, Historique, Rapports, Paramètres ; logo, écran d'accueil, gestion des canaux et export PDF/CSV/JSON.

### Aide contextuelle de l’interface — priorité 2 (RC5)

- Ajouter un petit bouton d'information circulaire « ⓘ » à côté de chaque bouton d'action, dans la fenêtre principale et les modules. Afficher une infobulle courte au survol et une explication plus complète au clic ou au clavier, accessible sans lancer l'action associée.
- Expliquer la fonction, les prérequis, les conséquences (effacement, écriture, lecture seule, autorisation administrative, retrait) et les cas de blocage. Indiquer clairement pourquoi une action est indisponible lorsque cela est possible.
- Couvrir les commandes de chaque onglet et les actions globales. Prévoir des libellés accessibles, ne pas déclencher d'opération USB depuis l'aide, ne pas encombrer les boutons et ne pas imposer de confirmation supplémentaire.
- Cette demande n'est pas prioritaire et ne retarde pas le lot de créations simultanées. Elle reste à implémenter lors de la refonte graphique.

## 9. Benchmark et historique comparatif — priorité 2

- Conserver le benchmark séquentiel déjà livré (64 Mio, 256 Mio, 1 Gio, 2 Gio ; synchronisations, SHA-256, lecture directe si possible et repli explicite).
- Ajouter nombreux petits fichiers (profil de référence : 2 000 fichiers de 4, 16, 64 et 256 Kio ; 166,02 Mio avec répartition égale), latences, erreurs, débit et fichiers/s. Ajouter test prolongé facultatif (exemple : 3 Gio), avec SHA-256 source/destination.
- Contrôler espace libre, cache, options de montage, identité du support et absence de tâche concurrente. Fichiers temporaires exclusifs, nettoyage sûr, aucun écrasement de données existantes. Avertissement de sauvegarde sur tout test d'écriture (risque des supports contrefaits).
- Aucun test d'écriture sur un support occupé ; aucun formatage automatique ni changement de système de fichiers sans confirmation explicite.
- Historique comparatif par clé, port nommé, vitesse négociée, système de fichiers (FAT32, exFAT, NTFS, ext4), taille et méthode, version Mahal, date et ISO si applicable. Comparaison non destructive des résultats existants ; ne jamais reformater pour comparer sans une demande explicite.
- Séparer les mesures synthétiques de celles des créations réelles. Indiquer le contexte de cache et les limites de comparabilité ; produire recommandations factuelles.

## 10. Chantiers complémentaires déjà identifiés

- F3 : capacité réelle, contrefaçons, fiabilité ; distinguer diagnostic rapide en lecture seule, test en écriture dans l'espace libre et test intégral potentiellement destructif. Confirmation et sauvegarde ; aucune promesse de préserver les données d'une clé frauduleuse.
- Gestionnaire des tâches et historiques : consultation, reprise, recherche, comparaison, rapports techniques ; conserver les résultats et distinguer l'intégrité du boot.
- Sécurité : protection explicite des disques système, du home et du swap ; revalidation autour des opérations destructrices ; audit du helper privilégié, des permissions, des fichiers temporaires et de la mise à jour ; signature indépendante des releases et vérification avant installation.
- Après V2 stable : prise en charge d'ISO Windows générales (WIM dépassant FAT32) et d'images Linux/IMG via moteurs adaptés, puis BIOS Legacy, multiboot, clonage et sauvegarde. Ces travaux ne doivent pas retarder la validation du moteur spécialisé SCCM de la V2.

## 11. Feuille de route proposée

| Version | Lot | Statut |
|---|---|---|
| 2.0.0-rc2 | Création, reprise, Debian | Publiée |
| 2.0.0-rc3-dev1 | Diagnostic USB | Publiée |
| 2.0.0-rc3-dev2 | Mise à jour au démarrage | Publiée |
| 2.0.0-rc3-dev3 | Cartographie des ports | Publiée |
| 2.0.0-rc3-dev4 | Benchmark séquentiel | Publiée |
| 2.0.0-rc3-dev5 | Archivage automatique | Publiée (code constaté sur `dev`) |
| 2.0.0-rc3-dev6 | Retrait sécurisé, intégrité documentée, archivage complémentaire | Publiée (code constaté sur `dev`) — recette matérielle requise |
| 2.0.0-rc3-dev7 | Parcours de mise à jour au démarrage | Publiée — recette réelle requise |
| 2.0.0-rc3-dev8 | Bilan final et chronométrage | Publiée — recette réelle requise |
| 2.0.0-rc3-dev9 | Surveillance bloc et noyau intégrée, contrôle de capacité explicite | Publiée — recette réelle requise |
| 2.0.0-rc3-dev10 | Nettoyage ciblé des ressources de fin de tâche | Publiée — recette réelle requise |
| 2.0.0-rc3-dev11 | Créations simultanées, un onglet et un service par clé, ordonnanceur mémoire à priorités | Publiée — recette réelle requise |
| 2.0.0-rc3-dev12 | Progression détaillée et graphique simple | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev13 | Cycle des onglets, refus de capacité visible et éjection ciblée | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev14 | Retrait sécurisé après annulation propre | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev15 | Fermeture des onglets annulés et reprise explicite | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev16 | Sélection directe des volumes USB | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev17 | Petits fichiers, latences, test prolongé | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev18 | Reprise individuelle sans dialogue de démarrage, regroupement des tentatives | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev19 | Protection batterie et arrêt préventif persistant | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev20 | Comparatif par clé/port/FS/méthode | Publiée — recette matérielle requise |
| 2.0.0-rc3-dev21 | Consolidation : SWAP, montages, identité, alimentation avant APT | Développée — recette matérielle requise |
| 2.0.0-rc3 | Recette consolidée des lots précédents | À valider |
| 2.0.0-rc4 | F3 et historique avancé | RC4-dev1 : premier profil ; recette et test intégral à venir |
| 2.0.0-rc5 | Refonte graphique, aide contextuelle ⓘ, logo, écran d'accueil, exports | À développer — priorité 2 |
| 2.0.0-rc6 | Sécurité, signature des mises à jour, recette complète | À développer |
| 2.0.0 STABLE | Première version stable après validation | À valider |
| 2.1 et suivantes | Images bootables universelles, multiboot, clonage | Évolutions ultérieures |

La répartition des lots est une proposition et ne constitue pas un engagement de livraison. Les priorités 1 passent avant les benchmarks supplémentaires.

## 12. Recette de non-régression et matériel

- Tests automatisés sans disque réel avant chaque packaging ; vérification du paquet extrait non privilégié et de l'installation/mise à jour Ubuntu MATE.
- Refaire la recette sur une même image Windows/SCCM et plusieurs clés, même port et même méthode, entièrement via l'interface ; comparer les mesures intégrées au benchmark.
- Tester ensuite des images Windows/SCCM d’environ 10 Gio et 116 Gio sur supports adaptés. Préserver tout support partiellement créé et préférer la reprise à l’effacement.
- Tester fermeture de l'interface, service indépendant, pause, reprise, annulation, arrêt brutal et redémarrage. Vérifier l'absence de reformatage et de recopie inutile en reprise.
- Tester la disponibilité des documents avant/après fin, fermeture, redémarrage et nettoyage ; contrôler les statuts d'échec et le rattrapage.
- Tester liaison USB 2.0, déconnexion imprévue, erreurs d'E/S, les cas d'éjection de la section 4, les benchmarks sur supports de recette sauvegardés.
- Valider UEFI et Secure Boot sur une machine de recette sans données sensibles, sans déclencher involontairement un déploiement SCCM.
- Avant STABLE, terminer une recette matérielle et de sécurité ; les tests unitaires ne certifient ni la mémoire flash, ni l'amorçage, ni l'absence absolue de risque.

## 13. Références techniques

- Cahier des charges et code DEV5 : https://github.com/ThorinFutDeChene/Mahal/tree/v2.0.0-rc3-dev5
- Retour de recette n° 001, fichier fourni par l'utilisateur (2 décembre 2026).
- UDisks2, manuel de référence, opération `power-off` et avertissement relatif aux périphériques multi-unités : https://storaged.org/doc/udisks2-api/latest/udisksctl.1.html


## 14. Correction prioritaire issue de la recette — DEV13

- Une fois la tâche terminée, fermer automatiquement son onglet lorsque le support n'est plus détecté de manière fiable, après un délai de lecture de six secondes. Une mise hors service par UDisks2 rend le périphérique logiquement absent ; la déconnexion physique ultérieure n'est pas nécessairement observable. Conserver un bandeau de résultat et, uniquement si confirmée et toujours valide, l'autorisation de retrait. Ne jamais fermer une tâche active ou dont l'état est indéterminé.
- Au prochain démarrage ne pas rouvrir les tâches terminées. Exceptions : tâches interrompues/échouées avec point de reprise exploitable, montages résiduels ou nettoyage nécessaire. Depuis DEV15, une annulation volontaire n’est plus restaurée sur la seule présence d’un checkpoint. Aucun effacement de rapport, journal ou checkpoint. Les anciens refus de capacité ne sont pas rééjectés rétroactivement.
- Refus de capacité avant formatage : alerte rouge et gras, capacité disponible, requise (marge comprise) et manque. Aucun partitionnement ni formatage. Les manques d'espace constatés plus tard sont également signalés, sans prétendre préserver le contenu antérieur si le formatage est déjà fait.
- Dès le refus explicite de capacité, le service de la tâche tente le démontage normal puis l'éjection sécurisée de la seule clé concernée, sans attendre la fin d'une autre création. Respecter les protections d'identité, de topologie, de SWAP, de dépendances bloc et de remontage ; un marqueur d’annulation concurrent avec le refus ou un nettoyage incomplet interdit cette tentative spécifique. Depuis la DEV14, l’annulation volontaire acquittée dispose de sa propre finalisation. Pas de succès de retrait sans réponse UDisks2 positive et disparition vérifiée, pas d'éjection automatique sur erreur générique. Conserver séparément le statut d'échec et le résultat du retrait dans le journal et le rapport. Si retrait non confirmé, ne pas autoriser le débranchement.
- Recette : déclencher un refus avec une clé sauvegardée trop petite pendant une autre création ; contrôler que la seconde tâche continue, que la première clé n'est pas formatée, que le message rouge et le résultat de l'éjection restent lisibles, que l'onglet se ferme et qu'il ne réapparaît pas au prochain lancement. Tester une éjection refusée, un rebranchement, un inventaire indisponible et une reprise après interruption.


## 15. Correction prioritaire — DEV14 : retrait après annulation propre

- Après « Annuler proprement », attendre le point d'arrêt coopératif de la tâche, la fermeture des fichiers, la synchronisation ciblée si un montage en écriture de Mahal est actif, et le démontage normal des montages de la tâche. Ne jamais interrompre de force un formatage ou une synchronisation en cours pour accélérer le retrait.
- Le service tente ensuite automatiquement la mise hors service UDisks2 de sa seule clé, sans attendre la fin d'une autre création. Respecter tous les contrôles d'identité, de topologie, de SWAP, de dépendances et d'absence de remontage. Avant confirmation, afficher « ne retirez pas la clé USB ». Seule l'éjection confirmée autorise le retrait.
- Séparer l'annulation, la qualité de sa finalisation et le résultat de l'éjection. La création annulée ne devient pas réussie. Conserver les rapports, journaux, fichiers partiellement écrits et éventuels points de reprise. Une reprise n'implique pas que la clé annulée est déjà amorçable.
- Ne pas déclencher cette procédure sur une interruption externe, un arrêt brutal, une erreur générique ou un échec de synchronisation/démontage. Si l'éjection est refusée, afficher le motif et ne pas autoriser le débranchement. En cas de succès intégral obtenu avant la réception tardive de l'annulation, conserver le résultat réussi et son éjection normale.
- Recette : annuler une création en préparation, copie, pause et vérification, dont une pendant le traitement d'une autre clé. Contrôler le bandeau vert uniquement après confirmation de l'éjection, les checkpoints et le rapport. Tester également une déconnexion, une erreur de synchronisation, un montage occupé, un refus UDisks2 et un signal externe. La simulation ne remplace pas ces essais matériels.


## 16. Correction prioritaire — DEV15 : cycle des onglets annulés

- Une tâche volontairement annulée et terminale est traitée comme une tâche réussie pour le cycle de vie de son onglet, sans changer son statut métier d’annulation. Fermer automatiquement l’onglet après six secondes d’absence logique confirmée du support ; ne pas le restaurer au prochain démarrage même si un checkpoint existe.
- Conserver les onglets actifs, les états indéterminés et les tâches avec montages résiduels ou nettoyage des montages en échec. Aucun débranchement n’est autorisé par la seule fermeture de l’onglet. Maintenir le bandeau et les règles d’éjection sûre de DEV13/DEV14.
- Depuis Nouvelle tâche, proposer « Reprendre une annulation » pour sélectionner explicitement une ancienne tâche annulée dont le service est arrêté et le checkpoint exploitable. Le moteur privilégié existant revalide l’identité, la partition, l’ISO et les réservations ; aucun formatage automatique. Préserver tous les rapports, journaux et checkpoints. Les tâches interrompues sans annulation volontaire gardent les règles de restauration précédentes.
- Recette : annuler une tâche disposant d’un checkpoint, contrôler la fermeture après retrait logique et l’absence de restauration au prochain lancement ; rebrancher la clé, retrouver le checkpoint et reprendre explicitement sans formatage. Simuler un montage résiduel et une observation USB indisponible : conserver l’onglet tant que la situation l’exige.


## 17. Correction prioritaire — DEV16 : sélecteur direct des volumes

- Remplacer le choix d’un dossier racine par une liste des volumes USB, actualisable sans redémarrage, avec modèle/série, périphérique, capacités, étiquette, format et état du montage. Aucun choix automatique du support ni écriture par le sélecteur.
- Création : volumes montés ou non et disque USB sans partition ; toujours confirmer l’effacement du disque entier. Reprise/vérification : partition EFI FAT32 identifiable, montée ou non. Benchmark : volume monté en écriture dans la session, montage vérifiable ; monter via Disques si nécessaire puis actualiser. Aucun montage automatique par Mahal pour le benchmark.
- Exclure les supports système, non USB, en lecture seule, complexes, non identifiables et réservés. Conserver un instantané de l’identité du disque et du volume ; revalider au lancement privilégié et avant les opérations destructives. Conserver le contrôle SWAP, les réservations, la confirmation, les points de reprise et les protections du moteur.
- Recette : sélectionner une clé montée, une non montée et une sans partition ; vérifier le filtrage des supports occupés, le refus après débranchement/rebranchement ou changement de partition, la confirmation explicite du disque entier, la reprise et le benchmark sans navigation dans les dossiers. Ne pas utiliser de support contenant des données non sauvegardées.


## 18. DEV17 — Profils de benchmark complémentaires

- Profil fixe de 2 000 fichiers : 500 par taille (4, 16, 64, 256 Kio). Données aléatoires, création exclusive dans un dossier dédié, fsync individuel et contrôle SHA-256. Débit, fichiers/s, latences applicatives de création/écriture/synchronisation, synchronisation seule et lecture/vérification (moyenne, P50, P95, P99, maximum et nombre de mesures). Les latences ne sont pas des latences matérielles pures. Lecture directe si possible, repli tamponné identifié, aucune erreur E/S masquée.
- Profil facultatif 3 Gio, méthode séquentielle existante, sans dépasser la limite de taille d'un fichier FAT32. Contrôle d'espace avec réserve ; profil petits fichiers avec arrondi et marge estimés. Les tests ne certifient pas la capacité physique.
- Préserver le sélecteur DEV16, le verrou exclusif, les contrôles d'identité du disque et du montage, la confirmation et la perte des privilèges avant écriture. Nettoyage d'un inventaire explicite de fichiers créés par le test, jamais récursif ni d'anciens résidus ; refus si montage/dossier/fichier modifié. En cas d'interruption brutale, conserver et signaler les résidus éventuels pour intervention manuelle.
- Rapport automatique par profil dans Benchmarks, journal dans Journaux, index dans Historique, méthode et version Mahal, aucune sélection de destination. Comparatif graphique dans DEV20.
- Recette : profils séquentiels, petits fichiers et 3 Gio sur clé USB sauvegardée ; relever le mode de lecture, les latences et les débits, vérifier l'intégrité, le nettoyage et l'archivage ; simuler manque d'espace, annulation et déconnexion. Les 297 tests unitaires ne remplacent pas cette recette.


## 19. Correction prioritaire — DEV18 : reprise individuelle dans le même onglet

- Supprimer toute proposition automatique de reprise au lancement. Après panne ou fermeture anormale, restaurer chaque tâche interrompue dans son onglet et chaque service actif dans son onglet. Une tâche interrompue sans checkpoint reste visible, mais sa reprise automatique ou manuelle depuis ce checkpoint est interdite. Aucun formatage implicite.
- L'utilisateur sélectionne la tâche concernée puis « Reprendre cette tâche ». La confirmation explicite reste associée à ce clic, jamais imposée au démarrage. Maintenir les contrôles d'ISO, d'identité disque/partition, de mémoire et de réservation par disque. Une reprise conserve l'identifiant propre du nouveau service, mais réutilise l'onglet existant ; toutes les commandes doivent cibler cette nouvelle tentative. Fermer le graphique de l'ancienne tentative, réinitialiser les estimateurs, ne pas modifier les autres onglets.
- Regrouper seulement les tentatives liées par `previous_job` dans les données privilégiées et dont le successeur a réussi ou possède un checkpoint valide. Les historiques, journaux et rapports restent distincts et conservés. Ne pas fusionner des tâches sur le seul modèle, le numéro de périphérique ou l'ISO. Si les liens sont ambigus, ou si un service est actif/indéterminé ou un montage résiduel nécessite un nettoyage, ne pas masquer l'onglet concerné. Ne plus proposer une ancienne annulation déjà reprise dans le sélecteur d'annulations.
- Recette : interrompre deux créations sur des supports sauvegardés, relancer le programme sans proposition de reprise, retrouver les deux onglets puis reprendre chaque tâche indépendamment. Interrompre et reprendre de nouveau une tâche : une seule tentative de la chaîne doit rester affichée, sauf nettoyage nécessaire. Vérifier les commandes et le graphique du nouvel identifiant, l'archivage des anciennes tentatives, les refus de reprise et les états sans checkpoint. Les 308 tests automatisés ne constituent pas une recette GTK/USB réelle.


## 20. Correction prioritaire — DEV19 : protection batterie

- Secteur détecté : aucune restriction liée au pourcentage de batterie. Sur batterie, seuil strictement inférieur à 10 % : arrêt préventif de toutes les créations, reprises et vérifications ; blocage des nouveaux traitements. Surveillance autonome dans chaque service, également pendant les pauses manuelles ou mémoire et après fermeture de l'interface. Lecture sysfs environ une fois par seconde aux points sûrs ; mesure inconnue explicitement distincte de 0 %. Prise en compte de batteries multiples et exclusion des batteries périphériques identifiées.
- Finir une préparation GPT/FAT32 déjà engagée, synchroniser la partition et le disque validés, enregistrer le checkpoint avant de traiter l'arrêt batterie. Avant toute préparation destructive, contrôle immédiat du seuil. Arrêt coopératif sans tuer le processus d'écriture. Synchroniser le montage en écriture de la tâche si applicable, démonter normalement, conserver les fichiers partiels et tous les rapports, journaux et checkpoints. Enregistrer cause, charge, heure, succès ou échec de la finalisation. Ne pas éjecter automatiquement lors d'un arrêt batterie : permettre la reprise sur la clé laissée branchée. Aucune autorisation de retrait sans confirmation UDisks2. Pas de vidage global des caches, de modification des paramètres d'énergie ni d'extinction forcée.
- Après retour du secteur ou charge redevenue suffisante : reprise explicite depuis chaque onglet conservé, y compris après un arrêt complet de la machine. Pas de reformatage quand le checkpoint est valide ; les fichiers conformes sont conservés et les fichiers incomplets contrôlés puis réparés par le moteur de reprise. Si aucune préparation n'a été validée, ne jamais créer de faux checkpoint ; relancer manuellement avec confirmation explicite si nécessaire. L'interruption batterie est distincte d'une annulation volontaire. Une erreur de synchronisation ou démontage est signalée sans déclaration de réussite. Benchmark : arrêt et nettoyage ciblé, relance manuelle du test. Mise à jour : bloquer le démarrage de l'installation sous le seuil hors secteur ; ne pas interrompre APT déjà en cours.
- Recette : seuil 10/9 %, secteur à 1 %, branchement du secteur pendant finalisation, arrêt d'une copie et d'une tâche mise en pause, deux clés en cours, fermeture de l'interface, arrêt du PC après finalisation et reprise des deux onglets. Tester mesures manquantes, défaillance de synchronisation ou démontage ; préserver les clés importantes. Une extinction brutale ou une E/S bloquée peut empêcher l'arrêt propre. Les 330 tests automatisés ne constituent pas une recette matérielle. Les services démarrés sur une version précédente restent inchangés.


## 21. DEV20 — Historique comparatif des performances

- Lire automatiquement les archives de Rapports et Benchmarks et les anciens benchmarks du dossier XDG local, sans réécriture, sans effacement, sans sudo ni sélection de destination. Présenter les rapports existants, y compris les résultats interrompus/échoués. Signaler les fichiers illisibles et incohérents ; ne pas doubler une mesure copiée. Limiter la consultation à 32 Mio par rapport et 20 000 fichiers, avec avertissement en cas de limite atteinte.
- Bouton « Comparatif des performances » : tableau triable, filtre par type de traitement, recherche par modèle, série, port logique, vitesse négociée, système de fichiers, ISO, méthode et version. Détail copiable. Barres de lecture/vérification et écriture sur une échelle commune pour les mesures compatibles dans le filtre (20 résultats visibles maximum, référence incluse). Aucune interprétation du port logique comme preuve du connecteur physique. Les nouveaux rapports enregistrent le noyau et une empreinte pseudonyme locale de machine si disponible, sans transmission réseau.
- Séparer benchmarks séquentiels, prolongés, petits fichiers, créations, vérifications et reprises. Comparer les tests réussis, intègres, avec taille, protocole, mode de lecture, version et environnement compatibles ; même empreinte ISO pour les créations/vérifications. Pas de classement des reprises à charge variable, des échecs, mesures incomplètes ou lectures mixtes ; anciennes mesures de version inconnue consultables sans classement. Les anciennes archives dépourvues de machine sont explicitement signalées. Les mesures restent observationnelles et les variables non contrôlées (charge concurrente, état du support, montage, caches) peuvent expliquer des écarts.
- Débits en Mio/s ; distinguer mesures applicatives des mesures bloc (couverture, maxima, événements noyau) et débit logique de vérification. Fichiers/s et latences des petits fichiers dans le détail. Donnée absente = indisponible et non 0. Le comparatif ne lance aucune écriture ni mesure USB. Commande utilisateur `--comparison-json` pour inventaire et erreurs.
- Recette : consulter les anciens rapports, lancer deux benchmarks de même taille et méthode sur deux ports, comparer les résultats, tester les filtres et le tri numérique, séparer les versions, tailles et modes de lecture ; vérifier la conservation des archives et les erreurs de lecture. Les 353 tests automatisés ne remplacent pas la recette graphique GTK sur l'ordinateur de l'utilisateur.


## 22. DEV21 — Audit ciblé et consolidation RC3

- Appliquer le contrôle du SWAP à toutes les sélections et reprises, y compris les anciens checkpoints, et avant les opérations destructives. Refuser les états non vérifiables. Ne pas désactiver le SWAP.
- Revalider identité de disque et de volume, absence de SWAP et montages visibles (`lsblk` et `mountinfo`) avant partitionnement/formatage. Refuser une ISO dans l’arborescence d’un montage de la cible, même si FUSE expose un autre numéro de périphérique. Ces contrôles ne suppriment pas toute course externe.
- Recontrôler le seuil batterie après téléchargement du paquet et avant APT. Ne pas interrompre une installation APT engagée.
- Conserver tous les modules des 20 DEV et les données de reprise. Documenter les constats, tests et limites dans `AUDIT_RC3.md`. Recette réelle avant clôture de la RC3 ; signature indépendante et audit de sécurité approfondi avant STABLE.


## 23. RC4-dev1 — Intégrité F3 sur espace libre

- Profil F3 accessible depuis Benchmark USB / Intégrité F3, sélection directe d'un volume USB monté en écriture. Première DEV volontairement limitée à un disque à volume unique et vide (y compris fichiers cachés) et sauvegardé, confirmation explicite, aucun formatage automatique. Refus SWAP, montages complexes, périphériques composites ou multi-unités, identité incertaine ; capacité annoncée distincte du volume testé. Dépendance Ubuntu `f3` ; pas de binaire téléchargé hors APT.
- Verrou système exclusif et privilèges abandonnés avant I/O. `f3write` et `f3read` dans un dossier neuf épinglé par descripteur, commandes fixes sans shell, contrôles d'identité pendant les traitements. Ne pas modifier le disque depuis un autre logiciel pendant F3. Aucune commande f3probe ou f3fix.
- Contrôler l'inventaire des fichiers N.h2w, la taille et la couverture de l'espace libre, synchroniser puis demander une libération ciblée du cache. Relecture F3 et compteurs exacts de secteurs de 512 octets : valider la somme des catégories et la couverture, ne pas déduire le succès du seul code de sortie. Distinguer aucune anomalie sur l'espace testé, pertes détectées et non concluant. Ne jamais certifier toute la capacité physique ni attribuer toute perte à une contrefaçon ; les caches internes ne sont pas réinitialisés.
- Nettoyage uniquement des fichiers identifiés du test réussi. Conserver les fichiers F3 en cas de pertes, erreur ou annulation ; arrêt du processus enfant, synchronisation ciblée en cas d'annulation et d'identité valide. Protection batterie, aucun redémarrage automatique du test, aucun retrait autorisé sans éjection. Rapports TXT/JSON, journal pendant l'opération et index automatiques ; historique F3 distinct et non classé avec les benchmarks de débit.
- Recette : F3 sur volume dédié vide, refus de support non vide ou multi-volume, annulation et retrait, anomalie simulée et réelle si support de recette disponible. Les tests automatisés portent sur les commandes, les sorties simulées et la finalisation sur fichiers temporaires, pas le matériel. La RC3 reste à valider physiquement ; test F3 intégral et reconnexion seront traités séparément avant clôture RC4.


## 24. RC4-dev2 — Contrôle destructif exhaustif du disque entier

- Bouton indépendant du profil F3 espace libre. Sélection du disque USB entier, sans partition montée ; sauvegarde préalable, confirmation explicite par saisie EFFACER et Polkit. Exclure disques système, SWAP, montages résiduels, dépendances, disques composites et multi-unités, identité incertaine ; stockage local non USB pour les documents et l’état utilisateur.
- Ouvrir sous verrou système exclusif, après contrôles et revalidation de l'alimentation, avec O_EXCL/O_DIRECT/O_NOFOLLOW ; vérifier numéro de périphérique, BLKGETDISKSEQ, taille et secteurs. Revérifier identité et montages après l'ouverture et pendant le test. Aucune réouverture ; transmettre uniquement le descripteur bloc et le verrou à un worker sans privilèges. Refus prudent si la méthode n'est pas prise en charge (Linux 64 bits et secteurs logiques de 512/4096 octets). Aucun f3probe/f3fix, réinitialisation ou réparation automatique.
- Écrire des données propres à chaque adresse logique sur l'intégralité de la capacité annoncée, synchroniser tous les 64 Mio et avant relecture, relire et comparer directement chaque secteur. Rapport de couverture, divergence, erreur, premier écart, temps et résultat de finalisation. Ni estimation de capacité contiguë ni certification de rétention sur la base de cette seule mesure. Motif SHAKE-256 et paramètres archivés pour future vérification après reconnexion.
- Arrêt coopératif si annulation, fermeture de l'interface ou batterie critique ; tenter fsync ciblé, ne pas annoncer un succès incomplet. Aucune restitution des données initiales, aucun reformatage, aucune reprise automatique, aucune autorisation de retrait sans procédure d'éjection. Rapport TXT/JSON et journal automatiques, catégorie d'historique distincte de F3 et des benchmarks.
- Recette : clé de test sauvegardée et démontée, refus disque monté, mauvais disque/instance, SWAP ou verrou actif, test de toute la capacité, divergence, interruption, éjection, reconnexion. Tests automatisés sur fichiers ordinaires et simulations uniquement ; intégration GTK, Polkit, O_EXCL sur disque physique et cas de panne à valider avant clôture RC4. Vérification après reconnexion à implémenter séparément.


## 25. RC4-dev3 — P0 : contrôle FAT32 avant reprise

- Avant montage de reprise ou de vérification, exécuter fsck.fat -n -v sur la partition démontée, sous réservation existante et accès exclusif en lecture seule ; contrôler identité, SWAP, montages et annulation/alimentation avant et après.
- Seul un retour 0 permet de poursuivre. Code 1 : anomalie ou incohérence signalée ; autres codes : contrôle impossible ou non concluant. Conserver code, durée, sortie et checkpoint. Aucun formatage, réparation, remontage en écriture ou nouvelle tentative automatique en cas d'échec. Ne pas conclure sur l'intégrité des données à partir d'un contrôle structurel réussi.
- Recette : R01 reprise d'un FAT32 sain ; R02 refus avant montage RW sur FAT32 incohérent ; contrôle interrompu, outil indisponible, déconnexion/remontage et protection batterie. Image temporaire pour le test de commande, simulations pour les refus ; recette physique indispensable.

## 26. Compléments de recette DEV16 — backlog consolidé

Les fonctions annoncées dans DEV17–DEV21 et RC4-dev1/dev2 sont des acquis logiciels à recetter, non à réimplémenter. Prioriser la sécurité des données et la reprise avant les performances. Ne publier aucune donnée client ni identifiant de support de production.

- **P0, prochain lot :** journaliser chemin, tailles, SHA-256 source/cible, tentatives, horodatage, identité, liaison et événements noyau ; confirmer les divergences par relecture indépendante, après démontage/purge ciblée/remontage RO. Distinguer contenu divergent stable, lecture instable, anomalie transitoire et E/S. En cas d'instabilité, interdire les écritures et proposer diagnostic croisé ; pas de réparation/formatage automatique. Ne pas assimiler cache Linux à cache interne de la flash.
- **P0 :** inventaire exhaustif en RO si le support est stable, avec bornes d'arrêt pour E/S/déconnexion/instabilité. Compter conformes, divergents, manquants, illisibles, supplémentaires/conflits et non contrôlés (nombre et volume), export détaillé. États finaux explicites dont échec confirmé mais vérification incomplète. Le boot UEFI/Secure Boot reste distinct.
- **P0 :** correction ciblée des fichiers manquants/divergents seulement sur support stable, confirmation explicite, FAT32 validé, tentatives limitées ; conserver conformes et fichiers partiels, synchroniser puis vérification finale intégrale. Pas de GPT ou formatage. Diagnostic et éventuelle réparation FAT32 séparés, explicitement autorisés et suivis d'un nouveau contrôle ; jamais sur lecture instable.
- **RC4 planifiée :** vérification du contrôle intégral après éjection/reconnexion, en lecture seule, avec identité et paramètres du motif vérifiés. Ne pas perdre cette fonctionnalité à cause de l'insertion P0.
- **P1 :** compléter la protection batterie DEV19 : avertissements avant tâche longue, perte secteur et santé dégradée si renseignée, batterie absente/inconnue distinctes, seuils configurables (proposition 20 %/10 %), durée restante et journalisation. Secteur détecté : aucune restriction sur le seul pourcentage. Préserver la récupération explicite et les protections du service indépendant.
- **P1 :** revoir l'ordonnanceur mémoire : préciser PSI full avg10, corréler MemAvailable, Dirty, Writeback, PSI E/S, SWAP et historique ; hystérésis/durée minimale, causes et durées explicites. Éviter les pauses injustifiées sans retirer la protection critique ni le multitâche.
- **P1 :** instrumenter déclencheurs, lots, octets, durées et erreurs de synchronisation ; comparer des stratégies bornées sur support sain, même ISO/port/moteur, y compris écritures prolongées, arrêt simulé et intégrité complète. Les temps d'attente fsync/sync ne sont pas tous évitables. Checkpoints durables, synchronisation finale et arrêts propres obligatoires. Aucun drop_caches global, swapoff, changement durable sysctl ou bridage automatique USB.
- **P1 :** compléter diagnostic USB existant : changements d'identité/liaison, lectures répétées RO, endurance et limites explicites ; ne pas déduire SuperSpeed du nom. Garder F3 et test total distincts, modes destructifs confirmés, pas de test concurrent, pas de lancement automatique après erreur. Comparatif par support/port/format et méthodes compatibles, débits logiques distincts des mesures bloc.
- **P2 :** graphique de session entière, zoom, marqueurs phases/pauses/erreurs, export PNG et archivage automatique dans Documents/Mahal (XDG). Garder l'historique 5 minutes, les JSONL et rapports après nettoyage, sans demander d'emplacement standard. Afficher les volumes non contrôlés et les états d'intégrité explicites sans surcharger l'écran principal. Aide contextuelle RC5 conservée.
- **Recette générale :** simulations d'erreurs E/S, déconnexion, divergence stable/instable, coupure, batterie absente/inconnue, pression mémoire et E/S, capacité insuffisante, benchmarks, exactitude des rapports et non-régression CheckPay sur USB2/USB3. Test réel du master sur support fiable, vérification intégrale et démarrage. Aucun essai destructif sur une clé de production ou support contenant des données non sauvegardées ; aucune coupure électrique volontaire.


## 27. RC4-dev4 — P0 : qualification des divergences SHA-256

- Avant reprise, conserver le contrôle FAT32 et monter RO pour inventorier et vérifier les fichiers existants. Une divergence de contenu de même taille déclenche exactement une relecture source/cible, avec démontage, purge ciblée et remontage RO de la cible et fadvise best-effort sur la source. Limites des caches internes et du loop explicites. Distinguer divergence stable, source instable, cible instable, anomalie transitoire, E/S et confirmation impossible. Aucune réussite automatique après une anomalie transitoire.
- Persister le premier écart avant confirmation ; conserver chemin relatif, taille attendue, octets lus, empreintes, horodatage, phase et diagnostic dans l'état et rapports. Identité/liaison au lancement et journal noyau horodaté dans les rapports existants. Ne pas attribuer automatiquement la cause à la mémoire flash. Compter les lectures de confirmation séparément et signaler le volume non validé.
- Le parcours de reprise déjà explicitement demandé peut recopier des fichiers manquants, tronqués ou divergents stables après l'ensemble du contrôle RO et revalidation disque/partition/SWAP/montage/ISO/alimentation. Aucune écriture si instabilité, E/S détectée, annulation pendant confirmation ou limite de 16 divergences. Une reprise liée à cette tentative inhibée est limitée à une vérification RO ; ce n'est pas une quarantaine globale par numéro de série. Vérification finale intégrale obligatoire avant succès. La correction dédiée avec confirmation après diagnostic reste au programme, ainsi que l'inventaire exhaustif en RO.
- Recette : R03/R04/R05 partiels, simulation de divergence stable, instable source/cible, retour conforme, E/S, interruption, échec de remontage, limite et reprise RO. Recette réelle des transitions de montage, du cache, de l'identité et du comportement GTK/Polkit indispensable. Ne pas tester sur clé de production suspecte. Ne pas publier de données client.


## 28. RC4-dev5 — P0 : vérification exhaustive et statuts indépendants

- Inventaire RO sans suivre les liens ni lire les fichiers ambigus. Catégories disjointes des fichiers attendus et volumes logiques (conformes, divergents, manquants, illisibles, instables, non confirmés, conflits, non contrôlés). Extras et conflits d'arborescence distincts, tailles constatées séparées ; dossiers manquants, erreurs de parcours. Ne pas déduire une absence si l'inventaire est interrompu. Poursuivre les divergences stables, arrêter dès la première E/S/instabilité/confirmation impossible ; annulation, batterie et identité maintenues. La limite de 16 divergences de DEV4 reste applicable à la reprise en écriture, non à la vérification exhaustive RO.
- Conserver les événements d'anomalie et confirmations SHA-256 dans un journal JSONL protégé, synchronisé et exporté sans privilèges dans Journaux, sans écrasement d'archives modifiées. Aperçu borné dans state.json, bilan complet des catégories et de la couverture. Échec complet, échec incomplet et contrôle non achevé distincts. Aucune nouvelle réparation dans ce lot.
- Séparer copie, intégrité, état du support et démarrage réel non testé ; afficher la portée du contrôle FAT32 et des confirmations de lecture, sans déduire de qualification globale de capacité. Une alerte de lecture non levée est transmise dans les reprises liées ; aucun retour au succès automatique malgré une passe ultérieure conforme. Pas encore de rapprochement global par support.
- Recette : cas mixtes stables, limites, E/S, fichiers ambigus, annulation et alertes anciennes ; recette réelle USB, GTK, Polkit et archives indispensable.

## 29. Compléments de qualification USB — backlog P0/P1 (issue #1)

- P0 : diagnostic ciblé d'un fichier divergent depuis le rapport archivé, en RO, sans ISO si l'empreinte attendue fiable a été enregistrée ; lectures indépendantes avec démontage/purge ciblée/remontage RO, durée et comparaison des hashes. Export de paramètres et contrôle externe sur un autre ordinateur sans Mahal ni ISO, aucune commande arbitraire privilégiée. Ne pas prétendre purger les caches internes.
- P1 : historique local par identité concordante de support (pas seulement le nom générique ou la série), date/machine/port/liaison/version/périmètre/résultat/journal ; alertes à la sélection, import externe distinct, nouvelle qualification explicite sans effacer le passé. Un résultat positif de capacité, un fsck sain ou un benchmark court n'effacent pas une instabilité historique.
- P1 : F3probe ou équivalent, version et sortie originale, capacité estimée et limite de méthode, confirmation destructive dédiée, aucun f3fix ni réduction automatique de partition. Capacité annoncée et estimée, structure, SHA-256, stabilité, couverture exhaustive et démarrage réel sont indépendants. Un succès rapide n'établit pas la fiabilité et ne dispense pas de qualification longue. Unités exactes secteurs/octet, Go/Gio calculés ; ne pas assimiler le champ Module ni le débit apparent de F3probe à une capacité utilisable ou un débit soutenu.
- P1 : compléter F3 espace libre existant : préparation de volume dédié uniquement explicitement autorisée, synchronisation durable après f3write, démontage/purge ciblée/remontage RO, f3read sans réécriture, maintien de la réservation et des vérifications d'identité ; conserver fichiers de test et manifeste, nouvelle passe autonome après éjection/reconnexion ou sur autre hôte, nettoyage ciblé choisi explicitement. Sorties complètes, codes, durées, octets, couverture, compteurs, événements noyau et limites. Pas de succès sur sortie inconnue/partielle/interruption ou pertes, même code 0. Le test brut et sa relecture après reconnexion restent distincts. Aucun test destructif automatique après erreur ; sauvegardes, sécurité disque/SWAP/montages, Polkit, batterie et arrêt propre impératifs.
- R15–R22 : lecture instable, retour conforme sans réhabilitation, diagnostic externe RO sans ISO, historique après reconnexion/reformatage et distinction des supports, contrôle rapide réussi/test long échoué, annulation avant destruction, changement de cible/remontage, copie complète avec contenu divergent et boot non testé.
- R23–R28 : capacité rapide conforme malgré instabilité historique, pertes F3read avec code 0, couverture incomplète, nouvelle passe F3read après reconnexion, unités exactes, changement de périphérique ou montage imprévu avant formatage. Les 28 scénarios sont un plan de recette, non une validation matérielle acquise.
- Ordre indicatif : réparation ciblée (DEV6), diagnostic fichier (DEV7), historique/alertes/import-export (DEV8–DEV10), test rapide et relectures F3/brutes après reconnexion puis qualification et audit (DEV11+). Conserver le reste du backlog, notamment batterie, mémoire, synchronisations, performances et graphiques. Ne publier aucune donnée client ni identifiant de support de production.


## 30. RC4-dev6 — P0 : réparation ciblée après vérification exhaustive

- Parcours explicite depuis l'onglet de la tentative en erreur : « Reprendre / réparer cette tâche », choix de la réparation puis confirmation distincte, sauvegarde requise. Le service reconstruit uniquement la liste exacte des anomalies autorisées à partir du journal de la vérification exhaustive protégée. Refus des audits incomplets, erreurs de lecture, alertes non levées, extras, conflits, journaux non concordants et anciennes tentatives remplacées. Limite prudente de 16 fichiers/dossiers au total ; une tentative dédiée par chaîne liée, pas de réessai automatique. Une nouvelle évaluation indépendante reste possible ; l'historique de fiabilité global n'est pas encore implémenté.
- Réutiliser l'identification et la réservation de la reprise, ISO identifiée par SHA-256, FAT32 contrôlé sans réparation, montage RO. Nouvel inventaire et contrôle intégral avant tout RW, mêmes défauts et tailles que la liste autorisée. Les fichiers à corriger sont lus deux fois avec démontage/purge ciblée/remontage RO de la cible entre les passes ; vérifier les hashes antérieurs lorsqu'ils existent, y compris les deux lectures de la source. Pour fichier manquant, confirmer absence et référence source ; pour taille divergente, confirmer aussi la stabilité du contenu présent. Toute nouvelle anomalie, variation ou confirmation impossible interdit le passage en écriture.
- Évaluer l'espace nécessaire aux temporaires sans troncature préalable de l'original. Revalider identité, montage et inventaire au passage RW, vérifier de nouveau les données avant chaque écriture/remplacement. Créer uniquement les dossiers autorisés, fichiers temporaires exclusifs, synchroniser puis contrôler leur SHA-256 avec conseil ciblé de libération du cache. Renommer sur la seule cible autorisée, synchroniser et journaliser. Aucune suppression de fichiers étrangers ou de résidus, aucun GPT/mkfs, aucun fsck réparateur. Un échec ou une interruption peut laisser une copie temporaire ou un remplacement non confirmé ; le renommage FAT32 n'est pas une garantie transactionnelle face à une coupure. Conserver preuves et checkpoint, reprise liée en vérification seule. Démontage/purge ciblée/remontage RO et vérification intégrale finale obligatoires ; intégrité et démarrage réel restent indépendants.
- Mesurer lectures du plan, relectures avant remplacement et octets écrits ; détails de plan, hashes, temporaires, opérations, erreurs et résultat dans l'état protégé et les événements repair_* du journal de vérification exporté. Les fonctions DEV3–DEV5 et les autres modules restent inchangés hors intégration nécessaire. Recetter R01–R28, particulièrement réparation de fichiers stables/manquants, refus de support instable, espace insuffisant, changement de cible, annulation, arrêt batterie, résidu temporaire, conservation des fichiers conformes et vérification froide finale sur support de test sauvegardé. Tests unitaires et simulations ne remplacent pas la recette matérielle USB/GTK/Polkit.
- Prochain lot : diagnostic ciblé d'un fichier en RO sans ISO si référence fiable, puis historique global et avertissements par support ; maintenir le backlog de qualification F3, reconnexion, performances et aide. Aucune donnée client publiée.


## 31. RC4-dev7 — P0 : diagnostic ciblé après échec

- Accès à l'ensemble des tentatives archivées accessibles, y compris support absent, sans superséder la chaîne de reprise. Extraire uniquement les anomalies de fichiers issues des états/journaux protégés, sans se limiter aux 16 premières ; limites explicites de lecture du journal (128 Mio, 100 000 chemins). Refuser chemins invalides, dossiers/journaux non protégés, référence ambiguë, service encore actif. Réutiliser une référence seulement si deux lectures source complètes et concordantes sont archivées, sans contradiction ni journal incomplet ; sinon vérifier l'empreinte ISO d'origine puis lire deux fois le fichier source. Référence conservée dans un rapport distinct, réutilisable même ISO absente. Ne pas traiter les rapports exportés comme une autorisation privilégiée.
- Service RO distinct, aucune réparation ni reprise automatique. Réservation exclusive par prudence, validation de l'identité disque/volume (série, UUID, PARTUUID, capacité, modèle et VID/PID/série USB disponibles), vérification de l'absence de SWAP, montages résiduels et tâches concurrentes. Démontage normal des volumes utilisateur (peut synchroniser des écritures préexistantes), fsck.fat -n -v démonté, deux montages RO séparés par démontage et purge ciblée des buffers bloc, revalidation à chaque transition, contrôle du montage RO, descripteurs sans liens ni franchissement. Aucun écrit volontaire sur la clé ni changement global du noyau. Annulation et batterie protégées, arrêt au premier défaut E/S ou montage non confirmé. Deux lectures avec taille réelle, SHA-256, octets et durée, y compris erreurs et résultats partiels disponibles ; pas de promesse de purge du cache interne. Une lecture conforme après divergence reste une anomalie.
- Rapport de diagnostic par fichier avec lien vers la tâche d'origine, référence, lectures, dates, support, port, liaison et avertissements. Le contrôle n'évalue pas toute la clé, ne certifie pas le démarrage et ne lève pas les alertes historiques. Les diagnostics liés inhibent également les reprises en écriture et la réparation de leur chaîne (pas encore une quarantaine globale par support). Un résultat positif local ne devient jamais l'état global verified. Pas d'éjection automatique ; éjection manuelle sécurisée avant reconnexion physique. Copie/exports TXT dans Documents/Mahal/Rapports, données JSON et procédure manuelle pour un autre Linux sans Mahal ; aucun import privilégié ou exécution d'un export. Import structuré, historique par support et avertissement à la sélection dans les lots suivants.
- Recette R15–R17 : source fiable avec ISO supprimée/déplacée ; source ambiguë avec recalcul, absence ISO, clé débranchée, autre port/poste, remplacement d'identité, FAT32 incohérent, montage concurrent, annulation/batterie, erreur E/S et instabilité, retour transitoire conforme, exports sans modification du support. Tester GTK/Polkit, archives, service et transitions réelles sur un support de test sauvegardé. Aucun résultat de recette matérielle déduit des tests unitaires. Maintenir les lots DEV8 et suivants (historique, avertissements, import, F3 et relecture après reconnexion), les recettes R01–R28 et les optimisations prévues. Aucune donnée client publiée.


## 32. RC4-dev8 — P1 : historique de qualification par support USB

- Historique local consultable sans clé branchée, distinct du comparatif de performances et sans opération privilégiée. Projection des archives Documents/Mahal/Rapports et Benchmarks et anciens dossiers XDG ; aucune migration ou modification des rapports, aucun serveur. Exclure les fichiers spéciaux et liens symboliques ; 32 Mio par archive, 20 000 archives et 512 Mio de budget de lecture (arrêt au prochain fichier), erreurs et limites explicites. Dédoublonner les copies strictes, conserver et signaler les versions contradictoires d'un identifiant. La consultation n'est pas une sauvegarde indépendante des archives ; les journaux protégés existants restent conservés selon les mécanismes de rapports.
- Regrouper uniquement sur la combinaison exacte modèle, capacité annoncée, VID/PID, série bloc et/ou série USB valable ; conserver les deux séries distinctes et ne pas assimiler absence à égalité. Ne jamais associer sur le nom générique, la seule série, /dev, le port, UUID ou PARTUUID. Après reformatage, changement de port ou d'hôte avec même tuple, historique conservé. Identités insuffisantes non regroupées, série partagée entre tuples différents signalée ; aucune preuve d'unicité matérielle ni rapprochement forcé. Une série peut être clonée. Identité initiale et contexte local consignés pour les nouveaux traitements interrompus ; distinguer sélection initiale et résultat mesuré.
- Afficher par support les dates et opérations, état, portée, machine pseudonyme, port, liaison négociée, méthode, octets et journaux disponibles, version, résultats et alertes ; détail JSON copiable via sélection du texte, filtre de recherche et maximum 2 000 lignes affichées par filtre. Indicateurs indépendants : capacité annoncée, capacité utilisable estimée (non évaluée sans test approprié), structure, contenu, stabilité des lectures, qualification de l'espace testé, démarrage réel. Distinguer dernier résultat par axe des anomalies historiques et des résultats non concluants. Un succès ultérieur, FAT sain, benchmark ou test brut positif ne supprime aucune alerte ni ne certifie toute la mémoire. Pas de verdict antifraude à partir du test brut. Les anomalies de source ou E/S n'identifient pas un composant fautif ; les écarts de contenu ne prouvent pas à eux seuls une panne matérielle.
- Recette R18/R19/R23/R24/R25 : archives identiques et contradictoires, supports de même modèle sans série, tuples différents avec même série, reformatage/reconnexion, retour conforme après instabilité, pertes malgré code succès, F3 ou brut incomplets, historique sans clé ni ISO, archives anciennes ou corrompues, limites et non-modification des rapports. Recette matérielle/GTK à effectuer. Les rapports locaux sont déclaratifs et modifiables par l'utilisateur : l'historique ne fournit aucune autorisation privilégiée, et ne bloque pas encore globalement les écritures. DEV9 avertissement à la sélection et DEV10 import externe distinct restent prévus ; conserver les protections de reprise liées, les recettes R01–R28, F3probe, passes après reconnexion et autres optimisations.


## 33. RC4-dev9 — P1 : avertissement à la sélection d'un support USB

- Réutiliser l'identité stricte DEV8 et l'historique complet, pas seulement le dernier test. Avertissement à la sélection de création, reprise, vérification, benchmark, contrôle destructif brut, réparation liée et diagnostic. Présenter l'origine et la portée des observations, les anomalies datées, les identités ambiguës et les archives partielles. Absence d'alerte ne vaut pas certification. Aucune donnée envoyée hors de la machine.
- Refuser préventivement dans l'interface les écritures de déploiement si une anomalie négative de stabilité cible ou de qualification est associée au tuple déclaré exactement concordant. Un écart stable de contenu ou FAT32 seul déclenche une alerte, pas une attribution de panne. Les confirmations et contrôles habituels restent obligatoires. Les diagnostics RO et tests de qualification restent accessibles (tests en écriture uniquement sur support sauvegardé et confirmation dédiée). Aucun formatage, réparation FAT32, réhabilitation ou suppression d'alerte automatique. Une identité partagée entre tuples distincts est signalée sans fusionner les rapports.
- Séparer l'information provenant des archives utilisateur de la protection du lanceur. Le lanceur ne lit que les états root protégés des tâches de l'utilisateur, avec accès par descripteurs sans lien symbolique, validation de propriétaire/mode/type et limites de lecture. En présence d'une instabilité cible historique exactement concordante, interdire les créations/reprises/réparations de déploiement même par le lanceur CLI, et conserver l'alerte dans les nouvelles vérifications RO. Ne jamais donner de pouvoir privilégié à un rapport utilisateur. Les anomalies de benchmark ou F3 uniquement archivées côté utilisateur bloquent l'interface mais ne constituent pas une preuve système opposable à une commande CLI directe. Historique absent ou partiel, identité insuffisante et limites sont signalés ; aucune garantie de verrou global, interutilisateur, interordinateur ou de fiabilité matérielle. Aucune modification du disque lors de la consultation.
- Recette R15/R16/R18/R19/R23/R24 : changement de port/reformatage, succès après anomalie, source instable distincte de cible, support de même modèle mais autre série, tuple incomplet, archives contradictoires, historique partiel, consultation annulée, refus en interface et au lanceur pour les états protégés, test RO possible, qualification sur support sauvegardé, absence d'accès privilégié aux archives utilisateur, non-régression des protections batterie/FAT32/SWAP/réservation. Recette réelle de l'interface et du lanceur obligatoire. DEV10 import externe distinct, DEV11–13 qualification F3 et reconnexion, puis audit RC4 ; maintenir le backlog P0/P1/P2.


## 34. RC4-dev10 — P1 : échanges de diagnostics entre postes

- Exporter une référence fiable issue de DEV7 avec un schéma versionné et un utilitaire autonome sans Mahal ni ISO lorsque SHA-256 est établi. Identité matérielle stricte (modèle, capacité exacte, VID/PID et série(s)), UUID FAT32 et PARTUUID GPT, chemin relatif, taille et empreinte attendues. Ne jamais traiter les champs de l'échange comme des commandes ou chemins de montage privilégiés. Aucune donnée envoyée automatiquement hors de la machine.
- Lecture externe non privilégiée : préparation manuelle déclarée (fsck.fat -n propre, purge des buffers ciblée, montage RO), vérification de la cible et de son montage, ouverture par descripteurs sans suivre les liens ni franchir de montage, SHA-256 et octets réellement lus. Conserver les erreurs et interruptions ; ne pas relancer après une erreur E/S. Deuxième passe sur la même machine avec référence identique et instance de montage différente. Le contrôle ne prouve ni l'invalidation du cache interne ni la fiabilité globale. Les résultats sont écrits hors du support et les fichiers existants ne sont pas remplacés.
- Importer uniquement après validation du format, des bornes, de la référence et des observations, recalcul du verdict et confirmation explicite. Stocker dans Imports USB ; origine externe non authentifiée, identifiants déclarés et empreinte de transport (pas une signature). Déduplication et conservation des contradictions, intégration de l'historique et avertissements DEV9 côté utilisateur uniquement. Aucun effet sur les états protégés, checkpoints, autorisations ou processus privilégiés. Les positifs ne réhabilitent pas automatiquement un support suspect. Le relevé texte F3probe externe peut être associé manuellement à un support identifié, sans interprétation automatique de la capacité ni verdict de fiabilité.
- Recette R17/R18/R23/R26 : export sans ISO ni clé, lectures sur second poste Linux, montage RO et changement d'instance réels, identité incompatible, fichier absent/divergent/instable, erreur E/S, interruption, import partiel, empreinte de transport incohérente, fichier non ordinaire/trop grand, doublons et contradictions, absence d'écriture sur la cible, séparation des archives externes et des états système, aucun verdict global. Maintenir les autres lots, DEV11 F3probe intégré, DEV12 relecture après reconnexion, DEV13 qualification complète, DEV14 audit RC4.


### RC4 DEV11 — F3probe et qualification de capacité

- Séparer F3probe (estimation algorithmique de capacité, destructif), F3 espace libre et contrôle exhaustif brut. Identification, sauvegarde, confirmation distincte, réservation, batterie, contrôle des montages/SWAP et géométrie. Jamais de lancement automatique après un échec ni de f3fix/formatage/réduction implicite.
- Utiliser les versions et options explicitement auditées ; refuser toute version ou sortie inconnue. Préserver la protection du descripteur exclusif de la DEV2, sans réouverture d'un chemin bloc ni reset USB. Adaptateur compilé et exécuté sans droits root, refus de démarrer sans prérequis, surveillance et arrêt de F3 avant libération du verrou. Synchronisation et contrôle final ; rapport non concluant si résultat incomplet ou cible incertaine.
- Conserver sortie brute bornée, code, version du paquet, tailles exactes annoncée et utilisable, nombre et taille de blocs, octets, Go/Gio, champ Module et cache estimatif distincts, durées et compteurs cumulés de lecture/écriture/reset, hôte/port/liaison et événements noyau accessibles. Les E/S ne sont pas une couverture exhaustive, le test rapide n'est pas un benchmark soutenu.
- R23/R27/R28 : capacité conforme avec alerte de stabilité conservée ; code 0 et sortie contradictoire jamais positifs ; calcul exact des octets à partir des blocs (491 520 000 × 512 = 251 658 240 000 octets, 234,375 Gio), aucune confusion avec Module ; mauvaise confirmation, prérequis absents, support monté/remplacé, interruption et erreur E/S refusées. Tests matériels sur support sacrifiable uniquement. Le contrôle de capacité ne constitue jamais une validation du déploiement. Les archives F3probe externes restent déclaratives, jamais une autorité système. DEV12 relecture après reconnexion et DEV13 qualification complète restent programmées, ainsi que l'audit DEV14.


### RC4 DEV12 — Rétention et relecture après reconnexion

- Contrôle brut distinct en lecture seule après éjection et reconnexion déclarées : reprendre motif SHAKE-256 par offset, chunk, capacité et taille de secteur exacts, seulement après écriture initiale complète et synchronisation confirmée. O_RDONLY/O_EXCL/O_DIRECT, verrou, détection instance noyau, identité déclarée, géométrie, absence de montages/SWAP et batterie. Une nouvelle instance noyau ne prouve pas une coupure électrique ; documenter les limites des anciens rapports et du changement de démarrage.
- Profil F3 avec rétention explicite : volume vide sauvegardé, couverture initiale démontrée, manifeste compact de la série 1.h2w…N.h2w (1 Gio sauf dernier fichier, taille exacte, répertoire dédié, UUID/PARTUUID), synchronisation et rapport initial. Nouvelle passe F3read seule sur montage FAT32/exFAT RO préparé manuellement, sans écriture ni nettoyage, contrôle d'identité et d'inventaire, sortie et compteurs vérifiés. Les autres profils conservent leur protocole. Ne pas présumer les données présentes après un formatage ou une interruption sans rapport. Démontage/purge/remontage automatique pour le premier F3read, préparation du volume, nettoyage ciblé explicitement confirmé, sorties complètes, import des résultats de qualification d'un autre poste et synthèse de qualification restent à traiter dans les lots suivants.
- R26 : deux passes liées sans réécriture, contrôle du motif et des compteurs ; refus de même instance (sur le même démarrage), mauvaise cible, manifeste invalide, montage RW ou concurrent, interruption et lecture courte ; ancien rapport F3 nettoyé non exploitable. Historique des anomalies maintenu même après un résultat conforme. Recette sur clé sacrifiable, aucun test destructif automatique après un échec. La capacité F3probe n'est pas une référence de motif pour relecture brute. DEV13 qualification complète et DEV14 consolidation restent programmées.


### RC4 DEV13 — Qualification F3 à froid, nettoyage et synthèse

- R26 : F3write seul avec couverture et manifeste synchronisés, fermeture des descripteurs, démontage normal, FSCK sans réparation, purge bloc ciblée et remontage réellement RO avant le premier F3read. Réservation exclusive continue, séparation des privilèges, contrôle strict du disque/volume, refus de transition inconnue et arrêt batterie/annulation. Journaliser les résultats séparément et conserver les fichiers. Tester la même instance montée, changement de cible, échec FSCK, UDisks refusé, superbloc RW, corruption malgré code zéro et interruption.
- Nettoyage explicitement confirmé, référence complète du test initial, montage RW préparé manuellement, suppression non récursive des seuls fichiers manifestés et contrôle d'identité avant chaque suppression ; échec/arrêt partiel signalé, pas d'effacement des archives. Synthèse indépendante de qualification, aucun résultat positif ne lève les alertes historiques.
- Préparation de ce lot limitée au contrôle d'un volume vide déjà formaté. La création facultative d'une partition ou d'un système de fichiers de test nécessite un parcours destructif séparé avec confirmation et recette ; elle n'est pas incluse. Sorties F3 intégrales, import interordinateur des passes F3/brutes et instrumentation avancée restent dans la liste d'attente ; ne pas les déclarer terminés. DEV14 audit de consolidation à mener avec recettes matérielles.


### RC4 DEV14 — Audit de consolidation

Voir AUDIT_RC4.md : contrôles de cohérence des compteurs F3/bruts, confirmation de synchronisation, conservation des manifestes interrompus et revalidation du nettoyage. R01–R28 restent soumis à recette ; les adaptations batterie/mémoire/synchronisation, les extensions F3 et l'export graphique restent ouverts. Aucune validation stable ou matérielle n'est présumée.


### RC4 DEV15 — Anticipation batterie

Avertissement 20 %, capacité pleine/de conception minimale connue 60 %, réserve estimée courte 15 min ; arrêt anticipé confirmé à cinq minutes du seuil de 10 % hors secteur. Pas de prédiction avec unités hétérogènes, batterie inactive ou mesures incohérentes. Confirmation avant opérations longues, journalisation des transitions et du motif d'arrêt, seuil critique historique conservé, reprise sans formatage si checkpoint valide. Les seuils restent fixes dans DEV15 ; réglages utilisateur, comparaison de la durée restante d'une tâche avec l'autonomie et recette réelle restent ouverts. Les appels noyau bloquants et les coupures instantanées ne peuvent être garantis. Pas de modification de la politique mémoire/sync ni d'arrêt brutal APT. Recette sur secteur/batterie et simulations sans coupure réelle ; R01–R28 restent distincts de la suite logicielle.


### RC4 DEV16 — Politique de pression mémoire

Protection immédiate si RAM disponible < 512 Mio ou non mesurable ; PSI mémoire full >= 10 % sur réserve réduite (20 % de RAM totale, bornée 2–4 Gio) pendant 6 s ; limitation de concurrence selon réserve et PSI corrélé ; reprise contrôlée 6 s puis parallélisme progressif. Fenêtre et unités PSI, Dirty/Writeback, SWAP et cgroup journalisés ; distinction I/O et mémoire sans causalité présumée. Batterie, annulation, priorité, checkpoints et synchronisation avant acquittement conservés. Aucune modification système globale. R08 simulé ; recette matérielle et comparaison de performances restent ouvertes. Prochaine DEV : instrumentation des synchronisations.


### RC4 DEV17 — Instrumentation des synchronisations

- Retour de recette : 1 997 synchronisations, 13 627,72 s cumulées (95,36 % de la phase de copie), sans distinction suffisamment précise des déclencheurs. Ce temps ne représente pas un gain récupérable garanti : les écritures nécessaires, le cache et le support peuvent en expliquer une partie.
- Aucun changement des fenêtres historiques de 64 Mio par fichier, 256 Mio ou 10 s par lot, ni des synchronisations de fin de fichier, de fin de copie, de réparation, de pause ou d’arrêt propre. Trace les fdatasync et sync -f du moteur, ainsi que les purges blockdev --flushbufs en catégorie distincte. Les contrôles d’identité et de montage restent obligatoires après la journalisation de début, avant l’appel. Un refus avant appel ne compte pas comme un appel exécuté. Pas de modification des paramètres du noyau, du SWAP, des pilotes ou des profils F3/benchmark.
- Chaque entrée comporte méthode, périmètre, déclencheur, phase, numéro de séquence, compteurs logiques, volume accepté depuis le dernier sync -f réussi, taille/âge de lot, position et octets depuis le précédent fdatasync si applicables. Contexte avant/après : RAM disponible, Dirty/Writeback, SWAP libre, PSI mémoire et I/O, compteurs bloc du disque réidentifié par DiskReader (secteurs de 512 octets), débit de liaison si disponible. Les différences de compteurs sont des observations du périphérique entier sur l’intervalle de collecte, pas des octets certifiés persistants dans la mémoire flash. Les délais de validation et de collecte locale sont séparés du chronométrage de l’appel.
- Journal append-only sync-events.jsonl dans le dossier protégé de la tâche : début et résultat, synchronisés localement ; archivage incrémental vers Documents/Mahal/Journaux/*_sync.jsonl, contrôle des appariements à la fin ou après interruption, sans réécriture des archives contradictoires. Une erreur de collecte ou d’archivage ne valide pas un appel manquant et ne masque pas une erreur E/S. Après défaillance du journal, conservation du préfixe et signalement d’une trace incomplète. Les mesures d’une ancienne tâche restent inchangées. Les purges bloc et les synchronisations d’arrêt ne sont plus confondues avec le temps de synchronisation de la copie. Agrégats par méthode et déclencheur, nombre, échecs/refus, cumul, moyenne, min/max et classes de latence. Le journal de performance n’est pas un checkpoint de reprise, et n’autorise aucune écriture privilégiée.
- 16 tests isolés réalisés (12 moteur/trace, 4 validation d’archive). Un test d’export incrémental supplémentaire intégré à la suite complète ; compilation et non-régression exigées avant publication. Recette sur support sain, mesures avant/après et coût des écritures de télémétrie locale à mesurer. La trace ajoute des lectures sysfs et des fsync du journal sur le stockage local ; elle ne réduit ni ne remplace les synchronisations USB. Les compteurs bloc et mesures mémoire peuvent être indisponibles. L'instrumentation détaillée ne couvre pas les appels internes des utilitaires externes ou les synchronisations implicites du noyau. Prochain lot : DEV18, politique adaptative bornée et validée comparativement.

### RC4 DEV18 — Synchronisations adaptatives bornées

- Politique adaptative expérimentale limitée au moteur de copie et reprise en écriture. Profil historique (64 Mio par fichier, 256 Mio ou 10 s par volume), protégé (32 Mio, 128 Mio ou 5 s) sur batterie confirmée, réserve RAM < 1,5 Gio, politique mémoire limitée/critique ou Dirty+Writeback >= 512 Mio ; élargi (128 Mio, 512 Mio ou 20 s) uniquement sur secteur confirmé, télémétrie fraîche, politique mémoire normale, réserve de 2 à 4 Gio selon la RAM totale, PSI mémoire full avg10 <= 2 %, PSI I/O full avg10 <= 5 %, Dirty+Writeback <= min(256 Mio, réserve/8), observations continues sur 6 s et deux syncfs périodiques réussis, non vides et <= 10 s. Un appel de synchronisation lent (>10 s), un manque de données ou une rupture d'observation annule l'élargissement ; l'état historique ou protégé est réévalué au prochain point de copie. Aucun seuil ne représente une certification de persistance ou une garantie de performance.
- Conservation de tous les contrôles d'identité et de montage, synchronisations de fin de fichier et de copie, pauses, arrêt propre, réparation et vérification froide. Un fichier plus petit déjà synchronisé en profil protégé reçoit aussi la synchronisation finale. Aucun changement de F3, des benchmarks, des pilotes, du SWAP ou des paramètres noyau. Aucun passage automatique en écriture supplémentaire. Les seuils sont vérifiés après les blocs de copie de 4 Mio ; le dépassement d'un seuil après changement de profil et les appels noyau bloquants ne sont pas bornés par cette politique. Aucun fdatasync ou syncfs interrompu pour respecter une durée cible.
- Profil et fenêtres effectives dans les détails de la trace DEV17, synthèse JSON et rapport de création. Le compteur d'évaluations n'est ni un nombre d'appels ni une mesure de temps. La politique de mémoire DEV16, la protection batterie DEV15 et l'ordonnanceur restent indépendants et prioritaires ; la télémétrie non fraîche ne permet jamais d'élargir la fenêtre. La latence observée du support n'autorise pas une extrapolation à d'autres clés.
- Dix nouveaux tests de politique et de déclenchement intégrés à la suite existante. Recette comparative DEV17/DEV18 obligatoire sur support sain sacrifiable, même ISO, même port et même machine, avec contrôle SHA-256 intégral après démontage/remontage RO. Mesurer débit, temps total, temps par méthode et déclencheur, coût de trace locale, RAM/Dirty/Writeback/PSI et réactions aux pauses et annulations. Ne pas interpréter le succès logiciel comme une recette matérielle ni annoncer un gain non mesuré. Les seuils de cette DEV sont des valeurs expérimentales fixes, non des réglages utilisateur. Prochain lot : DEV19 préparation sécurisée des volumes de test.
