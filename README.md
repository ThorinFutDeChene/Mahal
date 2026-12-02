# Mahal — USB Forge & Diagnostics

Logiciel de Thorinux Systems pour Ubuntu, développé en Python 3 / GTK 3.

**État : développement 2.0.0-rc3-dev1.** Cette version ajoute le premier lot du chantier RC3. La branche `main` est réservée aux versions stables après validation.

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

## Installation sur Ubuntu MATE

Télécharger le paquet et `SHA256SUMS.txt` depuis la publication GitHub, vérifier les empreintes des fichiers téléchargés puis :

```sh
sha256sum --check SHA256SUMS.txt
sudo apt install ./mahal_2.0.0-rc3-dev1_all.deb
mahal --version
mahal --self-test
```

Lancer ensuite **Mahal** depuis le menu des applications ou avec `mahal` (sans sudo). Systemd et le contrôleur mémoire cgroups v2 sont requis. Les droits administrateur ne sont demandés que pour les opérations de service.

## Construction depuis le code

```sh
bash build.sh
```

La construction exécute les 43 tests unitaires non destructifs (28 moteur et 15 diagnostic) avant de générer le paquet dans `dist/`. Aucun disque USB n'est utilisé par ces tests. Le paquet est indépendant de l'architecture CPU, mais le média produit est destiné au démarrage UEFI x86-64.

## Implantation

- `/opt/mahal/mahal.py` : code installé, appartenant à root.
- `/opt/mahal/usb_diagnostics.py` : module de diagnostic en lecture seule.
- `/usr/bin/mahal` : lanceur.
- `/usr/share/applications/mahal.desktop` : menu.
- `/usr/share/icons/hicolor/scalable/apps/mahal.svg` : icône provisoire.
- `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`) : journal de l'interface, sauf si l'ancien répertoire `thorinux-cle-usb-v2` existe déjà.
- `/var/lib/thorinux-cle-usb-v2` : magasin privilégié historique (points de reprise, journaux de service, verrou global). Conservé volontairement pour rester compatible avec les tâches antérieures. Le programme conserve ces données lors d'une mise à jour ou d'une désinstallation.

## Validation et feuille de route

Les tests unitaires intégrés ne constituent pas une validation matérielle ou un audit de sécurité. Avant de promouvoir en stable : installer sur Ubuntu MATE, valider Polkit, tester création/reprise après arrêt/redémarrage sur une clé USB dédiée et confirmer l'amorçage UEFI. Tester aussi le diagnostic sur des ports USB 2 et USB 3, des supports montés et non montés, et un journal inaccessible. Le benchmark, le contrôle F3, l'historique comparatif, l'écran d'accueil et les mises à jour automatiques ne sont pas inclus dans ce premier lot.

## Licence

GNU GPL version 3 uniquement (`GPL-3.0-only`). Voir `LICENSE`.
