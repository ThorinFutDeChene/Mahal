# Mahal 2.0.0-rc3-dev2 (préversion DEV)

Cette version ajoute la mise à jour de Mahal au démarrage, avant le benchmark USB.

- Vérification non bloquante des releases GitHub, canal DEV/STABLE persistant et contrôle manuel.
- Proposition automatique d'installation, confirmation et autorisation Polkit, contrôle SHA-256 et métadonnées du paquet, APT puis redémarrage.
- Verrou système commun avec les tâches USB ; aucune mise à jour pendant un service actif.
- Moteur RC2 et diagnostic RC3-dev1 conservés ; 64 tests unitaires.

**Préversion :** le flux complet de mise à jour GTK/Polkit/APT et le redémarrage doivent être validés sur Ubuntu MATE avec une release ultérieure. Le SHA-256 de la release et HTTPS ne remplacent pas une signature indépendante. Aucune installation silencieuse. Benchmark et contrôle intégral de capacité non inclus. Aucun changement de canal n'entraîne de rétrogradation.

Première installation manuelle : télécharger le `.deb` et `SHA256SUMS.txt`, vérifier le SHA-256 et exécuter `sudo apt install ./mahal_2.0.0-rc3-dev2_all.deb`. Démarrer `mahal` sans sudo. Les prochaines mises à jour seront proposées par le programme.
