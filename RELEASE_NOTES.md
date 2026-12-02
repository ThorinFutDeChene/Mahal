# Mahal 2.0.0-rc3-dev4 (préversion DEV)

- Nouveau bouton **Benchmark USB**, indépendant de la création bootable.
- Test séquentiel de 64 Mio, 256 Mio, 1 Gio ou 2 Gio sur un fichier temporaire exclusif, avec écriture synchronisée, relecture directe si disponible et contrôle SHA-256.
- Débits applicatifs en Mio/s, indication de la vitesse USB négociée et de la méthode de lecture, rapport JSON local.
- Supervision Polkit sous verrou commun, I/O avec les droits de l'utilisateur, confirmation et annulation.
- 102 tests automatisés, dont 21 nouveaux ; moteur de création, diagnostic, ports et mises à jour conservés.

**Préversion :** sauvegarder la clé avant un benchmark d'écriture. Une clé contrefaite peut corrompre ses données existantes ; ce test n'est pas une certification de capacité. Validation GTK/Polkit, périphériques physiques et performances à effectuer. Certains montages FUSE sont refusés si leur périphérique ne peut pas être vérifié. Après arrêt brutal, un fichier temporaire caché peut subsister.

Depuis RC3-dev2 ou ultérieur, utiliser le canal DEV et vérifier les mises à jour. Pour une installation manuelle, télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 puis `sudo apt install ./mahal_2.0.0-rc3-dev4_all.deb`.
