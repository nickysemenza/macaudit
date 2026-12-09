# Bounded registry license sidecar

This directory preserves upstream license files and notices omitted from the
specific registry crate archives listed in `manifest.json`. It is not a general
SPDX-text substitute, a wildcard version fallback, or a license-compliance
sign-off. No package source, notices generator, or lockfile is changed here.

## Manifest contract

`manifest.json` has `schema_version: 1` and two maps:

- `packages` is keyed by the exact string `name@version`. Each entry records the
  package's original Cargo license expression and registry source, the archive
  SHA-256 from `Cargo.lock`, its upstream repository and pinned revision, source
  verification evidence, and an ordered `license_files` array.
- `files` is keyed by repository-root-relative path. Each record contains the
  preserved file's SHA-256 and one or more immutable upstream source URLs,
  revisions, and original paths. Shared files are reused only after comparing
  their bytes at every applicable package revision.

Resolve `license_files` against the repository root, not this directory or the
working directory. Look up the exact package name and version only when the
package does not already ship license files. Do not use another version, infer
a file from the SPDX identifier, or scan unrelated sidecar directories. Check
the registry source and file hashes before consuming a fallback. The archive
checksum also permits checking that the entry describes the locked archive.

For example, the `anes@0.1.6` entry points to
`docs/licenses/anes/LICENSE-APACHE` and `docs/licenses/anes/LICENSE-MIT`.
`r-efi` deliberately points to `AUTHORS`: the complete MIT alternative and its
copyright notices are in that original upstream file, not a `LICENSE` file.

`license_text_status` distinguishes:

- `complete`: the full original text for `preserved_license` is preserved. For
  `r-efi`, this means the MIT alternative, not separate complete Apache/LGPL
  texts. Its original multi-license grants remain in `AUTHORS` unchanged.
- `notice-only`: the full original upstream licensing notice is preserved, but
  the license terms/attribution are not verified as complete. These entries must
  remain visible as limitations; a nonempty fallback is not proof of complete
  license terms.

## Provenance and scope

Every selected `.crate` archive SHA-256 in `manifest.json` is checked against
`Cargo.lock` by `cargo devtools third-party-notices`. Packages that publish
`.cargo_vcs_info.json` are pinned to their recorded commit SHA; legacy crates
without `.cargo_vcs_info.json` (`winapi-*-pc-windows-gnu@0.4.0`, `block@0.1.6`,
`leak@0.1.2`, `leaky-cow@0.1.1`, `mac@0.1.1`, `malloc_buf@0.0.6`) are matched
to their corresponding upstream commits in `manifest.json`.

Shared family files (`jni*`, `wezterm`, `lyon*`, `rust-ctor`, `pathfinder`,
`profiling`, `stacksafe`) are reused only where the upstream texts are
byte-identical across their recorded revisions. License/notice files are copied
verbatim without adding copyright holders, dates, headers, or substituted
license templates. Provenance lives in `manifest.json`, not inside those files.

## Unverifiable full-text cases

`objc2@0.6.5`, `objc2-encode@4.1.0`, and `objc2-foundation@0.3.2` each declare
MIT; at their pinned revisions `LICENSE.md` explains licensing and Apple
SDK-derived code without including full MIT terms or a copyright notice.
Likewise, `block@0.1.6`, `dwrote@0.11.5`, `leak@0.1.2`, `leaky-cow@0.1.1`, and
`mac@0.1.1` omit standalone `LICENSE` files in their upstream repositories, so
their upstream `README.md` notices are preserved verbatim. All of these entries
are explicitly marked `notice-only` in `manifest.json` and emit a visible
limitation notice in `THIRD-PARTY-NOTICES.txt`. No generic license template or
invented attribution is substituted.

## Updating

New versions require fresh inspection of their packaged source, Cargo metadata,
and VCS metadata. Retrieve files from the corresponding authoritative pinned
source, verify the source/archive and file hashes, and add exact-version entries.
Keep unresolved provenance or missing license terms explicit rather than
silently accepting another revision or inventing attribution.
