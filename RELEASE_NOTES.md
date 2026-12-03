# Mahal 2.0.0-rc4-dev3 — Contrôle FAT32 avant reprise

- Contrôle structurel non destructif avant montage de reprise/vérification, avec `fsck.fat -n -v` sur la partition démontée et revalidation d’identité.
- Refus si anomalie, contrôle impossible ou interruption ; aucune réparation ou reformatage automatique. Résultat, code, durée et extrait du journal dans les rapports.
- Tests automatisés sur simulations et image temporaire ; recette matérielle USB, GTK et Polkit indispensable. Le SHA-256 des fichiers reste obligatoire.
- La vérification après reconnexion de RC4-dev2 est conservée au programme. Les autres corrections de recette restent à réaliser.

Installer via la mise à jour DEV après la fin des tâches en cours.
