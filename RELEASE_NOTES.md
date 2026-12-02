# Mahal 2.0.0-rc3-dev15 (préversion DEV)

Correction prioritaire : fermeture des onglets après annulation volontaire.

- Onglets annulés : fermeture après six secondes d’absence confirmée de la clé, non-restauration au prochain lancement, même avec checkpoint. Exception : montage résiduel ou démontage en échec. Aucun changement de statut ni d'autorisation de retrait.
- Reprendre une annulation depuis Nouvelle tâche : sélection explicite d'un checkpoint historique, vérifications privilégiées existantes, aucun formatage automatique. Conservation des rapports, journaux et points de reprise.
- 269 tests automatisés. Recette réelle GTK/USB nécessaire. Aucun changement du moteur de copie, de l’éjection ni de l’ordonnanceur mémoire.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Ne pas rétrograder pendant une opération.
