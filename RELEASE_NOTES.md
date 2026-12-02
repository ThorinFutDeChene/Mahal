# Mahal 2.0.0-rc3-dev1 (DEV)

Premier lot du chantier RC3 : diagnostic USB en lecture seule, sans ISO ni droits administrateur.

- Identité du support, vitesse de liaison négociée et avertissement USB 2.0 ou inférieur.
- Topologie USB, contrôleur, systèmes de fichiers, montages, cache bloc et journal noyau accessible.
- Rapports JSON locaux sur demande ; commandes `mahal --list-usb` et `mahal --diagnostic-json /dev/sdX`.
- Moteur Windows/SCCM RC2 conservé et 43 tests unitaires (28 + 15).

**Limites :** préversion DEV. Aucun test de capacité réelle, aucun benchmark d'écriture, aucune comparaison historique automatique. La vitesse négociée n'est pas le débit mesuré. Le journal noyau peut être incomplet ou inaccessible. Validation sur Ubuntu MATE et clés physiques encore requise.

Installer après vérification de SHA256SUMS.txt : `sudo apt install ./mahal_2.0.0-rc3-dev1_all.deb`.
