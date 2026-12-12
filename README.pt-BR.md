# UnityRecomp Mobile

[English](README.md)

O UnityRecomp Mobile é um recompilador estático experimental de software Unity IL2CPP para Windows x64 com destino ao Android ARM64. A primeira release pública, **v0.1.0-alpha**, inclui o recompilador, um runtime parcial de compatibilidade com Windows, ferramentas gráficas e amostras próprias.

O recompilador lê código e metadata PE/COFF, traduz o fluxo de controle e o estado x86-64 para C++ e usa Clang do Android NDK para gerar ELF AArch64. O fluxo Unity usa o player oficial para Android da versão correspondente e uma `libil2cpp.so` ARM64 com o código traduzido de `GameAssembly`. O player Android fornece o renderizador, e as ferramentas adaptam os shaders D3D11 e assets Unity cobertos pelo pipeline.

- [Instalação, build e uso das amostras](docs/SETUP.md)
- [Recompilação, gráficos e compatibilidade](docs/ARCHITECTURE.md)
- [Changelog e resultados de testes](CHANGELOG.md)

Comece com `urm.bat translate` para as amostras Win64 e `urm.bat apk` para o diagnóstico Android. A compatibilidade com jogos depende de cada perfil. Obtenha o runtime da Unity e as demais dependências licenciadas separadamente.
