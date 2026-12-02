# Mahal 2.0.0-rc3-dev19 (préversion DEV)

- Sur secteur, aucun blocage lié au niveau de batterie. Sur batterie sous 10 %, chaque service arrête proprement son traitement, synchronise et démonte le support ; points de reprise et rapports conservés. Une préparation GPT/FAT32 engagée est finalisée avant checkpoint et arrêt.
- Chaque onglet interrompu reste accessible après extinction/redémarrage ; reprise explicite sans formatage si checkpoint valide. Pas d'éjection automatique pour l'arrêt batterie ; aucun retrait autorisé sans éjection confirmée. Les benchmarks s'arrêtent avec nettoyage ciblé.
- 330 tests automatisés ; recette réelle batterie/GTK/USB requise. Une coupure immédiate ou une E/S bloquée peut empêcher la finalisation.

Mettre à jour uniquement une fois toutes les tâches arrêtées. Les anciens services ne bénéficient pas de la protection jusqu'au lancement d'une nouvelle tentative DEV19.
