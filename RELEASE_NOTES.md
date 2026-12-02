# Mahal 2.0.0-rc3-dev10 (préversion DEV)

Priorité : contrôle et nettoyage automatique des ressources de fin de tâche.

- Contrôle des montages résiduels, démontage normal, répertoires de montage vides et vérification de la libération normale du loop associé à l'ISO.
- Nettoyage limité aux fichiers atomiques temporaires conformes du répertoire protégé de la tâche. Conservation des points de reprise, journaux, rapports et fichiers inconnus. Aucun détachement forcé de loop, aucun vidage global du cache ni du SWAP.
- Résultat du nettoyage dans le bilan TXT/JSON, distinct du résultat de vérification et de l'éjection.
- 203 tests automatisés. La création simultanée avec onglet par clé est le prochain lot prioritaire du cahier des charges ; elle n'est pas activée dans cette DEV10.

**Préversion :** recette physique, GTK et Polkit/UDisks2 requise. L'observation du loop est conservatrice et peut signaler une libération non confirmée. Les indications de libération des pages de cache ne garantissent pas le retour immédiat de toute la RAM. La signature indépendante des paquets reste à mettre en place.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev10_all.deb`.
