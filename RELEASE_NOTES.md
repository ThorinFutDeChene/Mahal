# Mahal 2.0.0-rc4-dev4 — Qualification des divergences SHA-256

- Contrôle de reprise initial en lecture seule. La divergence de même taille déclenche une seconde lecture source/cible après démontage, purge ciblée et remontage RO de la cible. Cache interne flash et cache du loop source non garantis.
- Empreintes stables, instables, source instable, anomalie transitoire et E/S distinguées. Toute incertitude bloque les écritures de la tentative ; la reprise liée est limitée à une vérification RO. Limite de 16 divergences. Aucune réparation FAT32 ni formatage automatique.
- Rapports : chemin, tailles lues, empreintes, heure, phase et état explicite ; volume non validé. Événements noyau consultables dans le journal E/S existant.
- Vérification finale intégrale obligatoire. Diagnostic exhaustif, réparation dédiée, test après reconnexion et recette physique restent à réaliser.

Installer via la mise à jour DEV après la fin des tâches en cours.
