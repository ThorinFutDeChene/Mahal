# Mahal 2.0.0-rc3-dev5 (préversion DEV)

Mise à jour prioritaire : rapports et journaux automatiques.

- Création automatique des dossiers Documents/Mahal/Rapports et Journaux ; bouton « Ouvrir le dossier Mahal ».
- Rapports TXT/JSON et journaux LOG nommés automatiquement, sans sélection de destination.
- Journalisation en cours d'opération : export non privilégié du service de création/reprise, enregistrement automatique des diagnostics, tests de ports et benchmarks.
- Conservation des résultats réussis, échoués, annulés ou interrompus ; rattrapage au lancement, états privilégiés protégés et anciennes données conservées.
- Cahier des charges V2 documenté ; 118 tests automatisés.

**Préversion :** recette GTK, export sous le compte utilisateur pendant une création réelle, fermeture anormale et mise à jour automatique à valider. Les tests automatisés ne manipulent aucun support physique. Les anciens JSON de diagnostic et benchmark sont conservés, sans migration automatique. Les rapports peuvent contenir des identifiants locaux ; ne pas les publier sans contrôle.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour une installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev5_all.deb`.
