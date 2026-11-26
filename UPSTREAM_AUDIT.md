<!-- coderabbit-ai-generated:v1 -->

# Upstream engine audit

Audited revision: `feef0240126d8b0e34db0dff4c63608ccb2aa265` of [jte/lua-decompiler](https://github.com/jte/lua-decompiler). The workspace is included with its original Apache-2.0 and MIT licenses.

| Component | Status | Reusable? | Gaps | Plan |
|---|---|---|---|---|
| engine, disassembler, decompiler, lua_ast | Rust parsing, decompilation, disassembly and CFG | Yes | Syntax validation and parser resource limits not independently established | Validate with version-specific fixtures and syntax parsers |
| deobfuscator | Implemented AST passes including folding, propagation, dead code, decoder evaluation and alias recovery | Yes, upstream CLI | Browser controls and pass statistics absent; equivalence and evaluator limits not audited | Audit and expose with diagnostics |
| web | wasm-bindgen and worker | Yes | Full security floor unverified | Add parser bounds and fuzz testing |
| cli | Native decompile, deobfuscate, disassemble and CFG | Yes | Native resource limits and report absent | Add bounded job/report layer |
| Ghidra | Absent | No | Native loader analysis unavailable | Optional future bridge |
| containers | Absent upstream | Browser adds gzip and single-entry ZIP | Nested and multi-entry archives unsupported | Extend with guarded recursion and fixtures |

`cargo test --workspace --locked` passed: two engine tests exercise a LuaJIT fixture and encoded Luau opcodes. The rest of the workspace reported zero tests. These do not establish independent syntax validation or every claimed version. Compiler warnings are present. See `ENGINE_MATRIX.md`.
