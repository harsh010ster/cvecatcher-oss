# ADR 0001: How base-image (OCI) advisories are expressed and matched

- Status: accepted (contracts v0.2)
- Context: WP-10 contract-change request. `AffectedRange` was designed for packages. Container base images
  (e.g. `node:20.11-alpine`) have no ecosystem-wide version scheme, and vendors rarely publish "image X tag range Y is
  affected". Most image vulnerabilities are really OS or language packages inside the image, and those are already
  covered by the SBOM (syft) with ordinary purls.

## Decision
1. **Packages inside images are matched as packages.** The SBOM of an image lists its OS and language packages, and
   matching treats them like any other purl. This is the main path and needs nothing image-specific.
2. **Base-image advisories** (rare: an advisory naming the image itself) use `AffectedRange` with
   `ecosystem: 'oci'`, `packageName: '<registry>/<repository>'` (e.g. `docker.io/library/node`), and:
   - `versions`: full tags known to be affected (exact match), and/or
   - `ranges` evaluated on the **numeric part of the tag** with the generic version scheme. Suffixes such as
     `-alpine` or `-bookworm` identify a *tag family*; a range only applies within one family.
3. **Fixes stay in the same tag family.** `OciAdapter.minimalSafeUpgrade` never switches OS flavour
   (`-alpine` → `-bookworm`), and the move is only proposed when the new tag exists in the registry.
4. **Digests** (`ManifestDeclaration.digest`) are kept so a remediation can pin `tag@sha256:...`.

## Consequences
- Image findings mostly come from the packages inside the image; base-image advisories are a small, explicit add-on.
- A tag family the generic scheme cannot order (e.g. date-based tags) produces no match rather than a wrong one; the
  matcher logs it.
