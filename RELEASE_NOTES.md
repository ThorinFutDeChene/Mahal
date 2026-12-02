# Mahal 2.0.0-rc2 (préversion DEV)

Première distribution Debian de Mahal par Thorinux Systems.

- Création Windows/SCCM UEFI GPT/FAT32, reprise sans reformatage et contrôle SHA-256.
- Journal persistant, détection des interruptions et service systemd indépendant.
- Lanceur `mahal`, installation dans `/opt/mahal` et intégration au menu Ubuntu.
- 28 tests unitaires intégrés exécutés lors de la construction.

**Préversion :** validation matérielle et démarrage UEFI à effectuer. Le diagnostic USB général, les benchmarks et les mises à jour automatiques ne sont pas encore inclus. La création efface le support après confirmation. Utiliser une clé de test sauvegardée.

Installation : télécharger le `.deb` et `SHA256SUMS.txt`, vérifier le SHA-256, puis exécuter `sudo apt install ./mahal_2.0.0-rc2_all.deb`. Démarrer `mahal` sans sudo.
