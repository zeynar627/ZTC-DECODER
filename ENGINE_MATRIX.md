<!-- coderabbit-ai-generated:v1 -->

# Engine format matrix

The upstream README lists the engine targets below. A format is not considered fully supported here until a representative fixture decompiles and the output passes a matching syntax parser.

| Format | Upstream target | Fixture and syntax validation in this checkout |
|---|---|---|
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:34a83a62f38b2760d3f0d8c701a12714f071fd5dc166c526e534a3b593357381 -->

| Lua 5.1, 5.2, 5.3, 5.5 | Yes | Not yet syntax validated for each version |
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:11f0cc5efe134d8aded6bbce196091146fe8363417d144c44ec6a3eea14abbc8 -->

| Lua 5.4 | Yes | One Lua 5.4.8 fixture decompiled by CLI and browser; both outputs passed `luac -p` |

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4ef2674c747ac7517af2efff68e008591169c5fd85c680c0f52e0c6f71483f34 -->

| LuaJIT 2.0 / 2.1 | Yes | Engine test and browser decompilation passed for a 2.1 fixture; converted 2.0 opcodes tested in the engine; syntax not independently validated |

<!-- /coderabbit-ai-generated:v1 -->
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a8ad4d5acc4bc10efbfacd99c1588e061a3c79893ff1ba64efedebec178f21e7 -->

| Luau 3–14 | Yes | Engine opcode test and browser decompilation passed for a v9 fixture; syntax and other versions not independently validated |

<!-- /coderabbit-ai-generated:v1 -->
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ef8b4b60cc3a47ad56e1066646cd7184ea3d97c8748789bd9b87cf6fb0525aa8 -->

| gzip, single-file ZIP | Browser extraction | LuaJIT fixture extracted and decompiled in each; multi-file and excessive-ratio ZIP rejected |

<!-- /coderabbit-ai-generated:v1 -->
| Native loader / custom VM / unknown encryption | No decompilation | Diagnosed; Ghidra not implemented |

The engine tests do not guarantee arbitrary inputs or every bytecode version are handled correctly.
