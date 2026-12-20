# Publishing licenses

Use the root `LICENSE` for LazyWolf and `THIRD-PARTY-NOTICES.txt` for component-specific terms. Keep the upstream copyright notices, disclaimers, extra license sections and applicable patent grants. Store both documents in UTF-8 with LF line endings. Earlier releases retain the license under which they shipped.

## Before packaging

1. When a module, compiler, Android runtime dependency or bundled resource changes, review its distribution terms, including file-level terms. Update the component scope, version, attribution and license texts together. For Go keep the module path, version, two spaces and bracketed product names on one line. For Android place the full Maven coordinate at the beginning of its own line.
2. Compare upstream materials and the two final texts. Record the reviewed SHA-256 digests in `LICENSES/reviewed.sha256.txt` only after this comparison. Never regenerate the review hashes automatically during a build.
3. Run `./build.ps1 -Target notices` and the normal builds. The checks cover declared modules, resolved Android artifacts, native binary metadata, packed notices and key links. They cannot identify every copied snippet, differently licensed source file or trademark. Review new materials manually.
4. Run `./build.ps1 -Target distribution` and `./build.ps1 -Target website` on the release files. Attach both documents and checksums to the release. Provide the exact tagged source alongside downloads. Verify the public files against local hashes.

## Website layout

Serve the static website at `/lazywolf/` with the root notice file beside `index.html`. Route the management page at `/lazywolf/admin/` to the home host. Proxy the existing `/app.js`, `/app.css`, `/lazywolf/api/` and `/claim/` paths separately. Restrict the website and downloads to known assets. Never expose the checkout. The home host still serves the console at `/` on its own port.
