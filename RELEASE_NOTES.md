# Mahal 2.0.0-rc3-dev8 (préversion DEV)

Priorité : bilan technique et chronométrage des créations, reprises et vérifications.

- Horodatage civil et temps monotones par phase, temps des synchronisations périodiques et finales, octets exacts et compteurs de fichiers, débits logiques clairement identifiés.
- Identification du support et de l'ISO, SHA-256, état d'intégrité, démontage et éjection distincts ; amorçage UEFI à tester.
- Résumé final automatique, bouton « Bilan de la tâche », rapports automatiques TXT/JSON, mesures partielles conservées en cas d'interruption.
- Algorithme de copie, paramètres de cache, points de reprise et procédure de mise à jour conservés. 163 tests automatisés.

**Préversion :** les mesures physiques bloc et noyau seront ajoutées dans un prochain lot. Les tests GTK, Polkit, UDisks2 et les essais matériels restent nécessaires ; les paquets ne disposent pas encore d'une signature indépendante.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour une installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev8_all.deb`.
