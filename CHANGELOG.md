# Historique des versions

## 2.0.0-rc2 — Première préversion Mahal

- Reprise du moteur RC2 de création de supports Windows/SCCM UEFI.
- Contrôle préalable de l'ISO et du contenu WinPE, copie, reprise et vérification SHA-256.
- Service systemd indépendant, suivi de la mémoire, journal et reprise persistante.
- Packaging Debian, lanceur Ubuntu/MATE et icône provisoire.
- Conservation du magasin de tâches historique pour éviter une rupture de reprise.

Restent à valider : essais matériels, installation et authentification Polkit sur Ubuntu MATE.
Restent à développer : diagnostic USB général, benchmark, écran d'accueil et mise à jour automatique.
