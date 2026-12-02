# Mahal 2.0.0-rc3-dev16 (préversion DEV)

Correction ergonomique prioritaire : choix direct des volumes USB, comme dans Disques.

- Liste actualisable avec modèle/série, périphérique, capacité, étiquette, format et montage. Aucun dossier racine à sélectionner pour Créer, Reprendre, Vérifier ou Benchmark USB.
- Création sur support USB monté ou non, y compris sans partition ; confirmation de l’effacement du disque entier. Reprise/vérification sur partition EFI FAT32 existante ; benchmark sur un volume monté et accessible en écriture uniquement.
- Revalidation de l’identité disque et partition lors du lancement ; exclusion des disques système, supports non identifiables ou déjà réservés. Aucun montage ni écriture par la sélection seule. Les contrôles existants restent actifs.
- 280 tests automatisés ; recette réelle GTK/USB nécessaire. Aucun changement de copie, reprise, éjection ou ordonnanceur.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Ne pas rétrograder pendant une opération.
