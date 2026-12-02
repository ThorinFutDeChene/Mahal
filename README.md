# Mahal — USB Forge & Diagnostics

Logiciel de Thorinux Systems pour Ubuntu, développé en Python 3 / GTK 3.

**État : préversion 2.0.0-rc2.** Le code de la première préversion est disponible sur la branche `dev` et sous le tag `v2.0.0-rc2`. La branche `main` est réservée aux versions stables après validation.

## Périmètre actuel

- Création de clés USB Windows / SCCM (GPT, partition EFI, FAT32, UEFI x86-64).
- Contrôle de l'ISO, de la structure FAT32 et de `sources/boot.wim`.
- Copie, reprise sans reformatage, vérification SHA-256 des fichiers.
- Journal d'opérations persistant, détection des interruptions, protection mémoire.
- Interface GTK non privilégiée, autorisation administrative via Polkit, service systemd indépendant.

**Attention :** la création efface intégralement le support sélectionné après confirmation. Utiliser uniquement une clé USB de test sauvegardée. La RC2 n'est pas encore un graveur universel d'ISO Linux/Windows ; elle refuse les fichiers dépassant la limite FAT32 et ne découpe pas automatiquement les WIM. La vérification des fichiers ne garantit pas l'amorçage réel : celui-ci doit être testé sur la machine cible.

## Installation sur Ubuntu MATE

Télécharger le paquet et `SHA256SUMS.txt` depuis la publication GitHub, vérifier les empreintes des fichiers téléchargés puis :

```sh
sha256sum --check SHA256SUMS.txt
sudo apt install ./mahal_2.0.0-rc2_all.deb
mahal --version
mahal --self-test
```

Lancer ensuite **Mahal** depuis le menu des applications ou avec `mahal` (sans sudo). Systemd et le contrôleur mémoire cgroups v2 sont requis. Les droits administrateur ne sont demandés que pour les opérations de service.

## Construction depuis le code

```sh
bash build.sh
```

La construction exécute les tests unitaires non destructifs avant de générer le paquet dans `dist/`. Aucun disque USB n'est utilisé par ces tests. Le paquet est indépendant de l'architecture CPU, mais le média produit est destiné au démarrage UEFI x86-64.

## Implantation

- `/opt/mahal/mahal.py` : code installé, appartenant à root.
- `/usr/bin/mahal` : lanceur.
- `/usr/share/applications/mahal.desktop` : menu.
- `/usr/share/icons/hicolor/scalable/apps/mahal.svg` : icône provisoire.
- `$XDG_STATE_HOME/mahal` (par défaut `~/.local/state/mahal`) : journal de l'interface, sauf si l'ancien répertoire `thorinux-cle-usb-v2` existe déjà.
- `/var/lib/thorinux-cle-usb-v2` : magasin privilégié historique (points de reprise, journaux de service, verrou global). Conservé volontairement pour rester compatible avec les tâches antérieures. Le programme conserve ces données lors d'une mise à jour ou d'une désinstallation.

## Validation et feuille de route

Les tests unitaires intégrés ne constituent pas une validation matérielle ou un audit de sécurité. Avant de promouvoir en stable : installer sur Ubuntu MATE, valider Polkit, tester création/reprise après arrêt/redémarrage sur une clé USB dédiée et confirmer l'amorçage UEFI. Le diagnostic général des supports, le benchmark, l'écran d'accueil et le système de mises à jour automatiques ne sont pas inclus dans cette RC2.

## Licence

GNU GPL version 3 uniquement (`GPL-3.0-only`). Voir `LICENSE`.
