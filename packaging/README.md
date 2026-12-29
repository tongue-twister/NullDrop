# NullDrop — Package Manager Manifests

Manifests in this directory track the latest published GitHub Release (`v2.1.0`).

## Scoop (Windows)

Users can install directly from the manifest URL:

```powershell
scoop install https://raw.githubusercontent.com/tongue-twister/NullDrop/main/packaging/scoop/nulldrop.json
```

To submit to a Scoop bucket (e.g. `ScoopInstaller/Extras`), copy
`packaging/scoop/nulldrop.json` into `bucket/nulldrop.json` and open a PR.

## Winget (`microsoft/winget-pkgs`)

Validate and submit the 3 manifests in `packaging/winget/` under
`manifests/t/TongueTwister/NullDrop/<version>/`:

```powershell
winget validate --manifest packaging/winget
# Then copy packaging/winget/*.yaml into your winget-pkgs fork under
# manifests/t/TongueTwister/NullDrop/2.1.0/ and open a PR.
```

## AUR (`nulldrop-bin`, Arch Linux)

Generate `.SRCINFO` and push to `ssh://aur@aur.archlinux.org/nulldrop-bin.git`:

```sh
cd packaging/aur && makepkg --printsrcinfo > .SRCINFO && git add PKGBUILD .SRCINFO && git commit -m "nulldrop-bin 2.1.0-1" && git push origin master
```

## `cargo-binstall`

Configured directly in `crates/cli/Cargo.toml` (`[package.metadata.binstall]`):

```sh
cargo binstall --git https://github.com/tongue-twister/NullDrop nulldrop-cli
```
