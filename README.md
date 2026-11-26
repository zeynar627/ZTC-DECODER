<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4393a7b18486b1ff5bcb02540822e3b0441ce4dfb5984eb53343ce4a4ce8de8d -->

# ZTC Lua Decompiler

ZTC is a browser workspace built on [jte/lua-decompiler](https://github.com/jte/lua-decompiler) at revision `feef0240126d8b0e34db0dff4c63608ccb2aa265`. Its Rust engine runs as WebAssembly in a worker; files stay in the browser. Upstream is licensed under Apache-2.0 or MIT; see the included licenses.

## Run locally

Install Rust with the `wasm32-unknown-unknown` target, Node.js and `wasm-pack` 0.15.1. From the repository root:

```sh
rustup target add wasm32-unknown-unknown
cd web
npm run build
python3 -m http.server 8080 --directory dist
```

Open `http://localhost:8080`. SHA-256 requires HTTPS or localhost. Upload by picker, folder, drop, or clipboard. Files are processed sequentially in this tab. The report and JSON share the same section data. The upstream CLI can also be used: `cargo run -p cli -- input.luac output.lua --decompile`.

## Deployment

`.github/workflows/pages.yml` builds and deploys on pushes to `main`. Configure GitHub Pages to use **GitHub Actions**, then merge these files into `main` or run the workflow. Alternatively upload `web/dist` to a static host serving WebAssembly. This checkout has not been deployed automatically.

## Scope and limitations

The engine targets Lua 5.1–5.5, LuaJIT 2.0/2.1 and Luau 3–14. See `ENGINE_MATRIX.md` for tested formats. Output is not independently syntax checked and may be incorrect; generated names may be inferred. ZIP accepts one unencrypted entry, and gzip one payload, with a 64 MB and 1000:1 extraction guard. Nested archives, Ghidra, an HTTP API, ZIP export, per-pass statistics and browser deobfuscation controls are not implemented. Unknown or encrypted input is diagnosed, not decrypted. The worker has a 60-second timeout and WebAssembly memory limit, but full parser recursion and native resource limits, fuzzing and other requested sandbox guarantees have not been verified. Do not rely on this build for untrusted files where those guarantees are required.


<!-- /coderabbit-ai-generated:v1 -->