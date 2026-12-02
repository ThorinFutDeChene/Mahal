# Mahal 2.0.0-rc3-dev7 (préversion DEV)

Priorité : parcours des mises à jour au démarrage.

- Sans mise à jour, sans réseau ou en cas de refus, utiliser la version installée ; délai maximal de recherche UI de 12 s.
- Si une mise à jour est acceptée, téléchargement vérifié, autorisation Polkit, installation APT, puis redémarrage automatique de Mahal. Aucune nouvelle tâche USB pendant le choix et l’installation ; suivi d’une tâche existante prioritaire.
- En cas d’échec, contrôle de l’état du paquet avant de réautoriser l’utilisation ; aucun lancement avec un paquet partiellement installé.
- Conservation du moteur, du diagnostic, du benchmark, de l’éjection et des rapports. 151 tests automatisés.

**Préversion :** validation réelle GTK, Polkit, APT et redémarrage nécessaire. Les paquets ne disposent pas encore d’une signature indépendante. Les essais physiques USB restent à effectuer.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour une installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev7_all.deb`.
