# UnityRecomp Mobile

[Português (Brasil)](README.pt-BR.md)

UnityRecomp Mobile is an experimental static recompiler for Windows x64 Unity IL2CPP software targeting Android ARM64. The first public release, **v0.1.0-alpha**, includes the recompiler, partial Windows compatibility runtime, graphics tools and original samples.

The recompiler reads PE/COFF code and metadata, lifts x86-64 control flow and machine state to C++, and uses Android NDK Clang to emit AArch64 ELF. The Unity path uses the matching official Unity Android player and an ARM64 `libil2cpp.so` containing lifted `GameAssembly` code. For graphics, the Android Unity player supplies the renderer while the tools adapt supported D3D11 shader bytecode and Unity assets.

- [Install, build and run the samples](docs/SETUP.md)
- [Recompilation, graphics and compatibility](docs/ARCHITECTURE.md)
- [Changelog and test results](CHANGELOG.md)

Start with `urm.bat translate` for the original Win64 fixtures and `urm.bat apk` for the original Android diagnostic. Commercial game support is profile-specific. Unity runtime components and other licensed dependencies must be obtained separately.
