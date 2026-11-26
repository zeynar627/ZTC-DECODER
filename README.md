<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4393a7b18486b1ff5bcb02540822e3b0441ce4dfb5984eb53343ce4a4ce8de8d -->

# ZTC Lua Decompiler

ZTC is a browser workspace built on [jte/lua-decompiler](https://github.com/jte/lua-decompiler) at revision `feef0240126d8b0e34db0dff4c63608ccb2aa265`. Its Rust engine runs as WebAssembly in a worker; files stay in the browser. Upstream is licensed under Apache-2.0 or MIT; see the included licenses.

## Run locally

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:fa463929014060cc8c3f03b49838231c7779dc912c27eddd5dfa4eb4c3f537a6 -->

The repository includes the ready-to-run website and its compiled WebAssembly engine. Install Python 3, then run from the repository root:

```sh
./run-local.sh
```

On Windows, run `run-local.bat` with Python 3 installed. Open **http://localhost:8080/** and keep the terminal open. The site needs a local web server; opening the HTML file directly will not load its worker. SHA-256 requires HTTPS or localhost. Files are processed in your browser.

### Rebuild the engine

The Rust engine source and upstream CLI are included in this repository. To rebuild the website after modifying the engine, install Rust, Node.js and `wasm-pack` 0.15.1, then run:

```sh
rustup target add wasm32-unknown-unknown
cd web
npm run build
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:b78ae51d422a44cd9c0dbab083bd6523a2c6e1314912a80e141bd40af42f0d6c -->

This refreshes the checked-in files `web/www/pkg/lua_decompiler_web.js`, `web/www/pkg/lua_decompiler_web_bg.wasm` and `web/www/pkg/BUILD-INFO.txt`, and creates `web/dist` for deployment. Commit all three generated files together when updating them.

<!-- /coderabbit-ai-generated:v1 --> To use the native CLI, run `cargo run -p cli -- input.luac output.lua --decompile` from the repository root.

<!-- /coderabbit-ai-generated:v1 -->

## Deployment

`.github/workflows/pages.yml` builds and deploys on pushes to `main`. Configure GitHub Pages to use **GitHub Actions**, then merge these files into `main` or run the workflow. Alternatively upload `web/dist` to a static host serving WebAssembly. This checkout has not been deployed automatically.

## Scope and limitations

The engine targets Lua 5.1–5.5, LuaJIT 2.0/2.1 and Luau 3–14. See `ENGINE_MATRIX.md` for tested formats. Output is not independently syntax checked and may be incorrect; generated names may be inferred. ZIP accepts one unencrypted entry, and gzip one payload, with a 64 MB and 1000:1 extraction guard. Nested archives, Ghidra, an HTTP API, ZIP export, per-pass statistics and browser deobfuscation controls are not implemented. Unknown or encrypted input is diagnosed, not decrypted. The worker has a 60-second timeout and WebAssembly memory limit, but full parser recursion and native resource limits, fuzzing and other requested sandbox guarantees have not been verified. Do not rely on this build for untrusted files where those guarantees are required.


<!-- /coderabbit-ai-generated:v1 -->