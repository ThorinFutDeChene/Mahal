# Mahal 2.0.0-rc4-dev5 — Vérification exhaustive et statuts d'intégrité

- Vérification RO exhaustive en présence de divergences stables, fichiers manquants et conflits ; arrêt au premier défaut de lecture ou instabilité. Comptage disjoint, couverture explicite, journal détaillé des anomalies archivé.
- Statuts de copie, intégrité, état du support et démarrage indépendants. Une vérification conforme après une alerte non résolue dans une chaîne de reprises ne réhabilite pas le support. Pas encore d'historique global par clé.
- La protection FAT32, le SHA-256 obligatoire, la limite de 16 divergences pour la reprise en écriture et les arrêts batterie sont conservés. Aucune nouvelle fonction de réparation en DEV5.
- Recette physique et tests GTK/Polkit avant promotion. Voir issue #1 pour les compléments de qualification USB/F3.

Installer via la mise à jour DEV après la fin des tâches en cours.
