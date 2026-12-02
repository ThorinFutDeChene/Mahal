#!/usr/bin/env bash
# Publish only this development lot, never the main/stable branch.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=ThorinFutDeChene/Mahal
remote="https://github.com/${repo}.git"
base=v2.0.0-rc3-dev4
tag=v2.0.0-rc3-dev5
asset=mahal_2.0.0-rc3-dev5_all.deb
for cmd in gh git dpkg-deb python3 sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Commande absente : $cmd" >&2; exit 1; }
done
# Test actual API access rather than treating a credential-status warning as proof of failure.
gh api user --jq '.login'
[[ $(gh api "repos/$repo" --jq '.visibility') == public ]]
[[ $(gh api "repos/$repo" --jq '.permissions.push') == true ]]
gh auth setup-git
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# Clone existing history; never create a second root commit or overwrite published files.
git clone --branch dev "$remote" "$work/repo"
cd "$work/repo"
if [[ $(git rev-parse HEAD) != $(git rev-parse "$base^{commit}") ]]; then
    echo 'La branche dev a avance depuis RC3-dev4. Publication refusee pour eviter une regression.' >&2
    exit 1
fi
if git show-ref --verify --quiet "refs/tags/$tag"; then
    echo 'Tag deja present. Verifier la publication existante ; aucun remplacement automatique.' >&2
    exit 1
fi
files=(src/mahal.py src/reports.py src/usb_benchmark.py src/usb_diagnostics.py src/usb_ports.py packaging/control
       build.sh README.md CHANGELOG.md RELEASE_NOTES.md CAHIER_DES_CHARGES.md publish-rc3-dev5.sh)
for file in "${files[@]}"; do
    cp -- "$source_dir/$file" "$file"
done
chmod 755 build.sh publish-rc3-dev5.sh
bash build.sh
# Stage only the intended changes, not local configuration, logs or credentials.
git add -- "${files[@]}"
git diff --cached --stat
git var GIT_AUTHOR_IDENT >/dev/null
git var GIT_COMMITTER_IDENT >/dev/null
git commit -m 'Mahal 2.0.0-rc3-dev5: rapports et journaux automatiques'
git tag -a "$tag" -m 'Mahal 2.0.0-rc3-dev5'
git push --atomic origin HEAD:refs/heads/dev "refs/tags/$tag"
gh release create "$tag" "dist/$asset" dist/SHA256SUMS.txt \
    --repo "$repo" --verify-tag --draft --prerelease \
    --title 'Mahal 2.0.0-rc3-dev5' --notes-file RELEASE_NOTES.md
mkdir "$work/check"
gh release download "$tag" --repo "$repo" --dir "$work/check"
(cd "$work/check" && sha256sum -c SHA256SUMS.txt && cmp "$asset" "$work/repo/dist/$asset")
gh release edit "$tag" --repo "$repo" --draft=false --prerelease
gh release view "$tag" --repo "$repo" --json url,tagName,isPrerelease,assets
