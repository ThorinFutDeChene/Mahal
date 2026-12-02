# Mahal 2.0.0-rc3-dev14 (préversion DEV)

Correction prioritaire : retrait sécurisé après « Annuler proprement ».

- Arrêt coopératif, synchronisation ciblée des écritures puis démontage normal. Tentative d'éjection UDisks2 de la seule clé annulée, même pendant une autre création. Autorisation affichée uniquement après confirmation positive et disparition vérifiée.
- Annulation distincte d'une réussite de création ; fichiers partiels, éventuels checkpoints, journaux et rapports préservés. Pas d'éjection automatique après un arrêt brutal, un échec de synchronisation ou de démontage ou une erreur générique. Aucun démontage forcé.
- 265 tests automatisés. Recette réelle GTK/USB nécessaire. Aucun changement des algorithmes de copie ni des seuils mémoire.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Ne pas rétrograder pendant une opération.
