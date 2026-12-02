# Mahal 2.0.0-rc3-dev6 (préversion DEV)

Priorité 1 : retrait sécurisé, intégrité documentée et archivage complémentaire.

- Après réussite, tentative d'éjection UDisks2 du support identifié. Le message « Vous pouvez retirer la clé USB en toute sécurité » ne s'affiche qu'après réponse positive et disparition confirmée ; résultat de création et retrait distincts.
- Éjection manuelle depuis l'écran principal, avec raccourcis depuis le test des ports et le benchmark. Contrôle du verrou, de l'identité, de la topologie, du SWAP et des montages ; refus des lecteurs partagés ou non pris en charge.
- Vérification autonome renforcée : démontage, purge des buffers de la partition, remontage en lecture seule, SHA-256 fichier par fichier. Pas de vidage global du cache ni de garantie sur le cache interne de la clé. Amorçage UEFI à tester.
- Dossiers Benchmarks et Historique automatiques, index de rapports, copie du journal affiché, anciens rapports conservés. Cahier des charges V2 consolidé.
- 142 tests automatisés, sans support réel.

**Préversion :** recette UDisks2/GTK/Polkit, éjection réelle et reconnexion à valider. Si Mahal refuse l'éjection, ne pas retirer la clé sur la seule foi d'un succès SHA-256. Utiliser uniquement des supports de recette sauvegardés. Les rapports restent locaux.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour une installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev6_all.deb`.
