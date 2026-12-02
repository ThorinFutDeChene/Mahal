#!/usr/bin/env bash
# Initial public publication only. No force-push, no existing release replacement.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
repo=ThorinFutDeChene/Mahal
tag=v2.0.0-rc2
remote="https://github.com/${repo}.git"
if [[ ${1:-} != --accept-gpl-3.0-only || $# != 1 ]]; then
    echo 'La licence GPL-3.0-only est proposée. Pour la valider ET publier le code publiquement :' >&2
    echo '  bash publish.sh --accept-gpl-3.0-only' >&2
    exit 2
fi
for cmd in gh git dpkg-deb python3; do
    command -v "$cmd" >/dev/null || { echo "Commande absente : $cmd" >&2; exit 1; }
done
gh auth status
[[ $(gh api "repos/$repo" --jq '.visibility') == public ]] || { echo 'Le dépôt n’est pas public.' >&2; exit 1; }
[[ $(gh api "repos/$repo" --jq '.permissions.push') == true ]] || { echo 'Droits de publication absents.' >&2; exit 1; }
# Use the local CLI credential helper, not a token in the URL or in the source.
gh auth setup-git
remote_refs=$(git ls-remote --heads --tags "$remote")
if [[ -n $remote_refs ]]; then
    echo 'Dépôt non vide : publication initiale refusée pour ne rien écraser.' >&2
    echo 'En cas de publication partielle, contrôler les branches et la release avant de reprendre.' >&2
    exit 1
fi
if [[ -e .git ]]; then
    echo 'Ce dossier est déjà un dépôt Git ; utiliser une extraction neuve du kit.' >&2
    exit 1
fi
bash build.sh
git init -b main
# Fail before the first push if the local author identity is missing.
git var GIT_AUTHOR_IDENT >/dev/null
git var GIT_COMMITTER_IDENT >/dev/null
git remote add origin "$remote"
git add README.md LICENSE .gitignore
git commit -m 'Initialise Mahal (main reservee aux versions stables)'
git switch -c dev
git add src packaging build.sh publish.sh CHANGELOG.md RELEASE_NOTES.md
git commit -m 'Mahal 2.0.0-rc2: moteur RC2 et packaging Debian'
# Publish both branches and the explicit RC tag in one push.
git tag -a "$tag" -m "Mahal 2.0.0-rc2"
git push --atomic origin main dev "refs/tags/$tag"
gh release create "$tag" \
    'dist/mahal_2.0.0-rc2_all.deb' dist/SHA256SUMS.txt \
    --repo "$repo" --verify-tag --draft --prerelease \
    --title 'Mahal 2.0.0-rc2' --notes-file RELEASE_NOTES.md
# Verify the actual assets on GitHub before making the draft public.
check=$(mktemp -d)
trap 'rm -rf -- "$check"' EXIT
gh release download "$tag" --repo "$repo" --dir "$check"
(cd "$check" && sha256sum -c SHA256SUMS.txt)
gh release edit "$tag" --repo "$repo" --draft=false --prerelease
gh release view "$tag" --repo "$repo" --json url,tagName,isPrerelease,assets
