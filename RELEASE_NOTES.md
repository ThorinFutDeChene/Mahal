# Mahal 2.0.0-rc3-dev13 (préversion DEV)

Corrections prioritaires issues de la recette : cycle des onglets et capacité insuffisante.

- Fermeture automatique des onglets terminés après absence logique observée pendant six secondes. Au lancement, restauration des tâches actives ou réellement récupérables/à nettoyer, pas des anciens résultats. Rapports et checkpoints préservés.
- Alerte rouge et gras de capacité insuffisante, disponible, requis et manque. Retrait sécurisé automatique ciblé du support refusé, indépendamment de l'autre création, si les contrôles de démontage, identité et UDisks2 réussissent. Échec de création distinct du résultat de l'éjection. Aucun formatage en cas de refus initial.
- Bandeau de résultat après fermeture de l'onglet. UDisks2 peut masquer logiquement la clé avant son retrait physique ; ne jamais déduire une autorisation de la seule absence du périphérique.
- 253 tests automatisés, recette réelle GTK/USB à effectuer. Le refus reste prudent ; pas de modification des algorithmes de copie ni des seuils mémoire.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Ne pas rétrograder pendant une opération.
