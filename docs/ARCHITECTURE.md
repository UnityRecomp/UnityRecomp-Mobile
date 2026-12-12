# Architecture and compatibility

## x86-64 to ARM64

The PE loader reads sections, relocations, imports, exports, TLS and unwind data. The lifter reconstructs control flow and emits C++ for supported x86-64 and SSE instructions, including register, flag and memory effects. The pipeline groups generated code into translation units and NDK Clang emits AArch64 ELF. Dispatch, trampolines and generated wrappers bridge the Windows x64 and Android AAPCS64 calling conventions. Unsupported instructions, indirect targets and ABI cases can require additional work.

## UnityPlayer, IL2CPP and native libraries

An official Unity Android player for the same Unity version provides the engine, Android lifecycle and rendering. The Windows `UnityPlayer.dll` is used for analysis and comparison in the local workflow. Lifted `GameAssembly` code and IL2CPP export wrappers form an Android `libil2cpp.so`. The runtime maps local PE data, applies supported relocations and provides selected Win32 imports, TLS, exception handling, threading, file and socket operations. Some companion DLLs can be lifted into additional modules. Others require a compatible Android build and an ABI adapter. Service SDKs require separately obtained authorized dependencies and application credentials. Optional Steamworks and EOS bridges report unavailable without their local integration inputs.

## Graphics

The D3D11 path extracts DXBC programs from Unity shader data. For Vulkan it translates supported bytecode to SPIR-V and adapts shader bindings and Unity's Android shader container. For OpenGL ES it can pass suitable SPIR-V through SPIRV-Cross to generate GLSL ES and adapt parameter bindings. The official Android player submits rendering to the selected Android API. Shader translation coverage is per program and stage. Shader layouts, driver behavior and texture compression can differ. Texture tools cover DXT/BC families, ETC2 and selected HDR paths.

The graphics modules look for external tools under `deps/src`, including `build-spirv-cross/spirv-cross.exe` and the DXBC translator path defined in [shaders.py](../tools/urmrc/shaders.py). Vulkan helpers use the NDK shader tools. SMOL-V, bcdec and the texture tools are separate dependencies described by their source adapters. Install applicable dependencies from their upstream projects under their own terms.

## Among Us 3D case study

The local experiments used Unity **2022.3.62f2** and IL2CPP metadata **v31**. They informed the PE and multi-module runtime, UnityPlayer and IL2CPP bindings, DXBC shader and texture workflows, touch-to-mouse mappings, StreamingAssets handling, Windows path translation, and native audio and networking integration. Historical local testing reached the Unity player and later reported online matches and voice in a private build. The public alpha was verified with original fixtures and the diagnostic APK build. Commercial login, services and gameplay were outside verification of the public source snapshot.

Unity binaries, game data, executable inputs, translated commercial code, publisher SDK payloads and generated SDK bindings are obtained or generated locally where authorized. The project does not yet declare a license for its original code. Third-party dependencies retain their respective terms.
