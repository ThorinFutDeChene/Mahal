# Mahal — USB Forge & Diagnostics

Logiciel de Thorinux Systems pour Ubuntu, développé en Python 3 / GTK 3.

**État : développement 2.0.0-rc3-dev3.** Cette version ajoute le test rapide et la cartographie des ports USB au diagnostic RC3-dev1 et aux mises à jour RC3-dev2. La branche `main` est réservée aux versions stables après validation.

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
- Enregistrement volontaire d'un rapport JSON local dans `$XDG_DATA_HOME/mahal/diagnostics` (par défaut `~/.local/share/mahal/diagnostics`). Les rapports peuvent contenir des identifiants matériels et des chemins locaux ; ne pas les publier sans vérification.

Commandes de diagnostic, sans sudo :

```sh
mahal --list-usb
mahal --diagnostic-json /dev/sdX
```

Remplacer `/dev/sdX` par le chemin d'un disque USB affiché par la première commande.
Le diagnostic ne valide ni la capacité physique, ni la fiabilité de la mémoire flash.
Le journal peut être inaccessible selon les droits de l'utilisateur ; l'absence de message n'exclut pas un défaut.

## Mises à jour au démarrage (RC3-dev2)

La première installation de RC3-dev2 est manuelle si la version précédente ne possède pas encore le mécanisme de mise à jour. À chaque lancement ultérieur, une recherche non bloquante est effectuée sur les releases publiques du dépôt `ThorinFutDeChene/Mahal`, sans identifiants GitHub. Une indisponibilité réseau ou API ne bloque pas Mahal. La reprise des tâches a priorité.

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

## Installation sur Ubuntu MATE

Télécharger le paquet et `SHA256SUMS.txt` depuis la publication GitHub, vérifier les empreintes des fichiers téléchargés puis :

```sh
sha256sum --check SHA256SUMS.txt
sudo apt install ./mahal_2.0.0-rc3-dev3_all.deb
mahal --version
mahal --self-test
```

Lancer ensuite **Mahal** depuis le menu des applications ou avec `mahal` (sans sudo). Systemd et le contrôleur mémoire cgroups v2 sont requis. Les droits administrateur ne sont demandés que pour les opérations de service.

## Construction depuis le code

```sh
bash build.sh
```

La construction exécute les 81 tests unitaires non destructifs (28 moteur historique, 4 verrou de mise à jour, 15 diagnostic, 17 mise à jour, 17 ports USB) avant de générer le paquet dans `dist/`. Aucun disque USB n'est utilisé par ces tests. Le paquet est indépendant de l'architecture CPU, mais le média produit est destiné au démarrage UEFI x86-64.

## Implantation

- `/opt/mahal/mahal.py` : code installé, appartenant à root.
- `/opt/mahal/usb_diagnostics.py` : module de diagnostic en lecture seule.
- `/opt/mahal/usb_ports.py` : test rapide et cartographie des ports.
- `/opt/mahal/updates.py` : vérification et installation des publications GitHub.
- `$XDG_CONFIG_HOME/mahal/updates.json` (par défaut `~/.config/mahal/updates.json`) : canal de mises à jour.
- `/usr/bin/mahal` : lanceur.
- `/usr/share/applications/mahal.desktop` : menu.
- `/usr/share/icons/hicolor/scalable/apps/mahal.svg` : icône provisoire.
- `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`) : journal de l'interface, sauf si l'ancien répertoire `thorinux-cle-usb-v2` existe déjà.
- `/var/lib/thorinux-cle-usb-v2` : magasin privilégié historique (points de reprise, journaux de service, verrou global). Conservé volontairement pour rester compatible avec les tâches antérieures. Le programme conserve ces données lors d'une mise à jour ou d'une désinstallation.

## Validation et feuille de route

Les tests unitaires intégrés ne constituent pas une validation matérielle ou un audit de sécurité. Avant de promouvoir en stable : installer sur Ubuntu MATE, valider Polkit, tester création/reprise après arrêt/redémarrage sur une clé USB dédiée et confirmer l'amorçage UEFI. Tester aussi le diagnostic sur des ports USB 2 et USB 3, des supports montés et non montés, et un journal inaccessible. Le benchmark, le contrôle F3, l'historique comparatif des débits et l'écran d'accueil ne sont pas inclus dans cette version. La mise à jour doit encore être validée en conditions réelles (GTK, Polkit, APT et redémarrage).

## Licence

GNU GPL version 3 uniquement (`GPL-3.0-only`). Voir `LICENSE`.
