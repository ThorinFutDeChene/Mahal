# Mahal — USB Forge & Diagnostics

Logiciel de Thorinux Systems pour Ubuntu, développé en Python 3 / GTK 3.

**État : développement 2.0.0-rc3-dev2.** Cette version ajoute le mécanisme de mise à jour au démarrage au diagnostic RC3-dev1. La branche `main` est réservée aux versions stables après validation.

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

## Installation sur Ubuntu MATE

Télécharger le paquet et `SHA256SUMS.txt` depuis la publication GitHub, vérifier les empreintes des fichiers téléchargés puis :

```sh
sha256sum --check SHA256SUMS.txt
sudo apt install ./mahal_2.0.0-rc3-dev2_all.deb
mahal --version
mahal --self-test
```

Lancer ensuite **Mahal** depuis le menu des applications ou avec `mahal` (sans sudo). Systemd et le contrôleur mémoire cgroups v2 sont requis. Les droits administrateur ne sont demandés que pour les opérations de service.

## Construction depuis le code

```sh
bash build.sh
```

La construction exécute les 64 tests unitaires non destructifs (28 moteur historique, 4 verrou de mise à jour, 15 diagnostic, 17 mise à jour) avant de générer le paquet dans `dist/`. Aucun disque USB n'est utilisé par ces tests. Le paquet est indépendant de l'architecture CPU, mais le média produit est destiné au démarrage UEFI x86-64.

## Implantation

- `/opt/mahal/mahal.py` : code installé, appartenant à root.
- `/opt/mahal/usb_diagnostics.py` : module de diagnostic en lecture seule.
- `/opt/mahal/updates.py` : vérification et installation des publications GitHub.
- `$XDG_CONFIG_HOME/mahal/updates.json` (par défaut `~/.config/mahal/updates.json`) : canal de mises à jour.
- `/usr/bin/mahal` : lanceur.
- `/usr/share/applications/mahal.desktop` : menu.
- `/usr/share/icons/hicolor/scalable/apps/mahal.svg` : icône provisoire.
- `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`) : journal de l'interface, sauf si l'ancien répertoire `thorinux-cle-usb-v2` existe déjà.
- `/var/lib/thorinux-cle-usb-v2` : magasin privilégié historique (points de reprise, journaux de service, verrou global). Conservé volontairement pour rester compatible avec les tâches antérieures. Le programme conserve ces données lors d'une mise à jour ou d'une désinstallation.

## Validation et feuille de route

Les tests unitaires intégrés ne constituent pas une validation matérielle ou un audit de sécurité. Avant de promouvoir en stable : installer sur Ubuntu MATE, valider Polkit, tester création/reprise après arrêt/redémarrage sur une clé USB dédiée et confirmer l'amorçage UEFI. Tester aussi le diagnostic sur des ports USB 2 et USB 3, des supports montés et non montés, et un journal inaccessible. Le benchmark, le contrôle F3, l'historique comparatif et l'écran d'accueil ne sont pas inclus dans cette version. La mise à jour doit encore être validée en conditions réelles (GTK, Polkit, APT et redémarrage).

## Licence

GNU GPL version 3 uniquement (`GPL-3.0-only`). Voir `LICENSE`.
