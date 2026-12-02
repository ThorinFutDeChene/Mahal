# Mahal 2.0.0-rc3-dev12 (préversion DEV)

Progression détaillée et graphiques par clé.

- Phase, temps observé et pauses, octets et fichiers traités, débits logiques récents et moyens hors pauses, estimation lissée de la phase en cours lorsque mesurable.
- Graphique non modal des débits bloc lecture/écriture, cinq dernières minutes observées, sans interpolation des lacunes. Les relevés complets restent archivés.
- 241 tests automatisés. La recette GTK et les tests physiques de deux tâches restent requis. Ne pas confondre débit bloc, débit logique et vitesse USB négociée. L'estimation ne prédit pas le temps total de la tâche.

Mettre à jour sans tâche active. Le paquet ajoute python3-gi-cairo ; ne pas rétrograder pendant une opération.
