# Mahal 2.0.0-rc4-dev2 — Contrôle intégral du disque

- Nouveau test **DESTRUCTIF** : écriture et relecture de toute la capacité logique du disque USB démonté. Saisir EFFACER et autoriser Polkit ; sauvegarde impérative.
- Verrou système et O_EXCL, identité BLKGETDISKSEQ, descripteur O_DIRECT transmis au worker sans privilèges. Aucun formatage ou f3fix automatique, aucune reprise du test.
- Couverture et divergences, arrêt coopératif batterie/annulation, synchronisation, rapports automatiques, historique séparé. F3 espace libre reste disponible.
- 402 tests sur simulations et fichiers ordinaires ; USB réel, GTK et Polkit à valider. Test après reconnexion non inclus. RC3 matérielle non clôturée.

Installer via la mise à jour DEV après la fin des tâches en cours.
