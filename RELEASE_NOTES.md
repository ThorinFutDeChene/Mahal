# Mahal 2.0.0-rc3-dev9 (préversion DEV)

Priorité : contrôle de capacité explicite et surveillance intégrée USB / E/S.

- Estimation documentée avant toute écriture USB : taille ISO, contenu exact, marge FAT/GPT, capacité annoncée, refus avant partitionnement et formatage si insuffisante. Contrôle réel après formatage et avant copie.
- Suivi du disque USB entier dans le service indépendant, environ chaque seconde : débit bloc, volumes, requêtes/s, latences, occupation, liaison négociée. Revalidation diskseq, gestion des discontinuités, pauses et synchronisations.
- Événements noyau associés de manière indicative ; alerte informative en cas d'inactivité prolongée, jamais d'arrêt automatique sur débit nul. Les mesures bloc ne certifient pas la persistance physique dans la flash.
- Relevés chronologiques JSONL et résumé dans les rapports TXT/JSON de Documents/Mahal, même interface fermée ; couverture incomplète après arrêt brutal signalée.
- 187 tests automatisés. Algorithme de copie, retrait sécurisé et mécanisme de mise à jour conservés.

**Préversion :** recette physique, GTK et Polkit/UDisks2 requise. L'estimation FAT/GPT est prudente, et ne remplace pas le test de capacité réelle F3. Les paquets ne disposent pas encore d'une signature indépendante. Les graphiques en temps réel restent à développer.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev9_all.deb`.
