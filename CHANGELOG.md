# Changelog

## v0.1.0-alpha

- First public source release of the Windows x64 to Android ARM64 recompiler. Includes PE analysis, x86-64 and SSE lifting, C++ emission, AArch64 compilation and input profiling.
- Includes a runtime for selected Win64 imports, PE relocations, TLS, unwind data, dispatch, IL2CPP export wrappers and Android bridges for native libraries.
- Adds D3D11 DXBC shader extraction, SPIR-V and GLSL ES tooling, Unity shader container adaptation, and texture conversion helpers.
- Includes an original native Android diagnostic, an original Unity diagnostic and procedural shader samples.

### Release verification

- Win64 fixture comparison passed all 2,712 vectors over six exports. The small export translator rejected the unsupported CALL fixture as expected.
- The Android diagnostic APK built with an AArch64-only native library. APK verification passed for signature schemes v1, v2 and v3. ADB reported zero connected devices, leaving new on-device runs pending.
- The private Among Us 3D experiments informed the design. Their build, runtime inputs and logs are outside this release. See [architecture and compatibility](docs/ARCHITECTURE.md) for the tested Unity profile and the limits of the public alpha.
