# Mahal 2.0.0-rc3-dev17 (préversion DEV)

- Benchmark de 2 000 petits fichiers (500 × 4, 16, 64 et 256 Kio), fsync individuel et SHA-256 fichier par fichier. Débit, fichiers/s, latences applicatives et percentiles.
- Profil séquentiel prolongé 3 Gio. Aucun formatage. Les méthodes directes et tamponnées sont distinguées.
- Contrôles de montage et de l’espace, verrou commun, écriture non privilégiée, fichiers temporaires exclusifs et nettoyage non récursif, journaux automatiques. Utiliser uniquement un support sauvegardé.
- 297 tests automatisés ; recette réelle GTK/USB nécessaire. Aucun changement de copie, reprise, éjection ou ordonnanceur.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Ne pas rétrograder pendant une opération.
