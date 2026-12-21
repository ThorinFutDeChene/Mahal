# Mahal 2.0.0-rc4-dev41 - Fermeture et archivage des tâches

- Croix individuelle sur chaque onglet de tâche, hors Nouvelle tâche.
- Fermeture persistante par identifiant de tentative dans l'état utilisateur Mahal ; journaux, rapports, checkpoints et verdicts préservés.
- Abandon confirmé des échecs et interruptions ; vérification fraîche de systemd et des montages. Un service actif ou inconnu, ou un nettoyage non confirmé, reste visible, sauf absence documentée de loop pour une tentative qui ne l'a pas atteint.
- Nettoyage ciblé existant si nécessaire. Une annulation active n'est demandée qu'après confirmation distincte mentionnant le retrait sécurisé existant ; archivage uniquement après annulation propre et contrôles.
- Menu contextuel : fermeture individuelle ou groupée, consultation des journaux, archives. Aucune annulation de groupe ni action destructive sur USB.
- Les archives sont une préférence d'affichage, jamais une autorisation de reprise, d'écriture ou de requalification. Les alertes USB de DEV40 restent intactes.
- Six tests unitaires ajoutés ; recette GTK sur Ubuntu et validation physique restent obligatoires.
