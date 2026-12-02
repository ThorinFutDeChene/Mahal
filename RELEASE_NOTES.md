# Mahal 2.0.0-rc3-dev3 (préversion DEV)

- Nouveau bouton **Tester les ports USB**, indépendant du moteur de création.
- Détection du prochain branchement et mesure instantanée de la liaison négociée (sans benchmark).
- Topologie logique Linux et liens USB 2/SuperSpeed disponibles ; une liaison USB 2 ne prouve pas que le connecteur est limité à USB 2.
- Sélection d'une clé de référence et cartographie locale nommée par l'utilisateur, par machine.
- 81 tests unitaires, dont 17 nouveaux ; moteur de création, diagnostic et mécanisme de mise à jour conservés.

**Préversion :** les essais réels USB et le cycle de mise à jour GTK/Polkit/APT doivent encore être validés sous Ubuntu MATE. Aucun test d'écriture sur les supports dans ce module. Le benchmark sera traité au lot suivant. Éjecter proprement les supports avant de les déplacer.

Depuis RC3-dev2, sélectionner le canal DEV, puis vérifier les mises à jour. Pour une première installation manuelle : télécharger le paquet et `SHA256SUMS.txt`, vérifier le SHA-256 et lancer `sudo apt install ./mahal_2.0.0-rc3-dev3_all.deb`.
