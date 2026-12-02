# Mahal 2.0.0-rc3-dev11 (préversion DEV)

Première implémentation prioritaire des créations simultanées et de l'ordonnanceur mémoire.

- Maximum de deux tâches par session, un onglet et un service indépendant par clé, réservations système, pause/annulation/reprise/journal/bilan ciblés par identifiant.
- Ordonnanceur coopératif : priorité explicite ou plus ancienne tâche admissible, synchronisation avant pause, reprise après acquittement et stabilisation des ressources, protection critique. Rapports et checkpoints indépendants.
- Sources ISO et Documents locaux non USB vérifiables pour le parallélisme. Mise à jour, benchmark et éjection manuelle exclusifs ; retrait automatique propre à chaque création.
- 224 tests automatisés. Première recette matérielle sur deux clés sauvegardées uniquement ; aucun test matériel ou GTK effectué dans le conteneur. Plafond paramétrable et éjection manuelle parallèle non inclus. Signature indépendante des publications non encore disponible.

Utiliser le canal DEV, sans tâche active, pour mettre à jour et redémarrer. Pour une installation manuelle, vérifier le SHA-256 du paquet. Ne pas rétrograder pendant une tâche.
