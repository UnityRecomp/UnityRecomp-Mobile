# Contrato do runtime URM (recompilação estática x86-64 → AArch64)

## Entrada Android V19.3

O APK V18 responde por `dev.unityrecomp.mobile.unityprobe/com.unity3d.player.UnityPlayerActivity`. A biblioteca nativa resolve e inicia essa Activity com `PackageManager` e `startActivity`. A pesquisa de instalação fica restrita ao pacote declarado e a identificação da build usa o certificado e as entradas ARM64 do APK. A titularidade continua a cargo do fluxo do jogo. [V19.3](../reports/among-us-3d/RELATORIO.md#v193--detecção-de-apk-android-instalado)

## Validação gráfica V10

A sonda mede cor RGBA8 e profundidade float32 separadamente. `URMDepthRead` usa `sampler2D_float` ao copiar o depth buffer para RFloat. A tolerância de profundidade é 1e-4. A convenção GLES3 é normalizada por `1 - d`. Pixels iguais à limpeza são contados separadamente da escrita.

Os casos de Boot e Title registraram 150/150 profundidades equivalentes em Vulkan, com 106 escritas, e 148/148 em GLES3, com 104 escritas. Dois passes estavam ausentes no GLES3. [Resultados](../reports/among-us-3d/shaders/probe_startup.json)

## Modelo

- **Imagem:** o `GameAssembly.dll` original é mapeado como **dados** (não executável) e realocado para a base real (`urm::g_img`). Os ponteiros do guest são ponteiros do host (modelo de identidade). Com isso, ponteiros circulam sem conversão entre o código traduzido e a libunity.
- **Funções:** cada função x86-64 vira `void F_<rva>(urm::Ctx*)` em C++, compilado pelo NDK para AArch64.
  - `Ctx` guarda RAX..R15, XMM0..15, GS (TEB falso), MXCSR, DF e a palavra de controle x87 (`fpcw`).
  - As flags são variáveis locais calculadas só quando estão vivas.
- **CALL/RET:** CALL empilha o endereço de retorno do guest e chama o destino diretamente. RET desempilha.
- **Chamadas indiretas:** passam por `urm::call`, nesta ordem:
  1. tabela de funções traduzidas;
  2. pontes Win32;
  3. funções nativas registradas;
  4. caso contrário, **erro fatal** com o RVA.
- **Interpretação:** não há interpretação, emulação nem JIT. Uma instrução não suportada chama `urm::unsupported` e aborta com o RVA.

## ABI

| Fronteira | Contrato |
| --- | --- |
| Win64 (guest → guest) | RCX, RDX, R8, R9 e stack args em `[rsp+0x28+8k]`, 32 bytes de home space, flags voláteis. Flags consumidas depois de um CALL abortam (não é ABI). |
| Nativo → guest (`invoke_guest`) | Monta o frame Win64 abaixo do RSP atual, empilha o retorno sentinela e restaura os registradores ao voltar. É reentrante (callbacks). |
| Guest → nativo (`native_int_thunk`) | RCX, RDX, R8, R9 e `[rsp+0x28..]` vão para x0..x7 (AAPCS64). Vale **só para assinaturas inteiras ou de ponteiro**. |
| `il2cpp_*` exportadas | 241 wrappers gerados de `il2cpp-api-functions.h` (Unity 2022.3.62f2). Nenhuma tem parâmetro ou retorno float. Callbacks recebidos são registrados como nativos. `il2cpp_set_memory_callbacks` registra as 7 funções da struct. |
| Icalls (`il2cpp_add_internal_call`, `urm_icall.cpp`) | Na primeira chamada, a assinatura vem da metadata do próprio jogo, via API il2cpp traduzida (classe → método → tipos). Mapeamento Win64 → AAPCS64: inteiros, ponteiros e enums → x0..x7, depois pilha (até 16 argumentos); float/double → XMM_i → v0..v7. Structs por valor: 1/2/4/8 bytes em registrador inteiro; HFA → v regs; ≤16 bytes → 1 ou 2 x regs; maiores por referência. Retorno de struct via ponteiro oculto em RCX (Win64) ↔ x8/x0-x1/v0-v3 (AAPCS64). Overloads sem assinatura no nome precisam ter a mesma forma de registradores nas posições comuns. Fora disso aborta com o nome do icall. |
| `Il2CppSetFindPlugInCallback` | O GameAssembly Windows passa e espera UTF-16 (`Il2CppNativeChar = wchar_t`); o libunity Android usa UTF-8. `native_find_plugin_thunk` converte nos dois sentidos (buffer UTF-16 por thread). |
| Camada de compatibilidade gerenciada (`urm_compat.cpp`) | `RequireMethod` do player Android resolve `AudioSettings/Mobile` com `il2cpp_class_get_nested_types` e enumera seus métodos com `il2cpp_class_get_methods`. A metadata Steam contém `AudioSettings` no módulo de áudio, mas o stripping removeu `Mobile`. A enumeração de tipos oferece um handle restrito ao binding nativo após os tipos reais. A enumeração de métodos oferece os dois callbacks estáticos. Os handles servem à consulta de assinatura, à invocação e ao cache de array vazio do proxy. |

### Contrato de `AudioSettings.Mobile`

- A camada verifica o módulo, o namespace e o tipo declarante. Usa a classe e os métodos reais quando existem. O estado das enumerações fica no cursor do chamador.
- O proxy de `Mobile` é um tipo estático para uso nativo. A engine solicita um array de comprimento zero e o mantém como cache. Nesse caminho restrito, o runtime aloca um `System.Object[0]` gerenciado. Outros usos do handle de classe falham explicitamente no ponto de entrada.
- O getter retorna um `System.Boolean` boxed. Usa o getter gerenciado quando disponível. O IL oficial Windows retorna `false` e a classe removida deixa o evento sem assinantes gerenciados.
- O callback de alteração recebe um `System.Boolean` e retorna `System.Void`. O estado acompanha as mudanças de mute. Quando a classe existe, a camada chama os membros de áudio e o delegate conforme o getter e o evento reais. As entradas `il2cpp_runtime_invoke` e `il2cpp_runtime_invoke_convert_args` usam, respectivamente, o argumento por ponteiro e o argumento boxed.

## Processo e threads

- `ensure_process()` mapeia a imagem (`URM_GAMEASSEMBLY` ou `libGameAssemblyPE.so` ao lado de `libil2cpp.so`). Depois executa as callbacks TLS e `DllMain(DLL_PROCESS_ATTACH)` como o loader do Windows faz.
- Cada thread nova que entra em código guest recebe as callbacks TLS e `DllMain(DLL_THREAD_ATTACH)`.
- Cada thread tem uma pilha guest de 8 MiB com guarda, um TEB falso (0x08 StackBase, 0x10 StackLimit, 0x30 Self, 0x58 array TLS, 0x60 PEB, 0x68 LastError) e a cópia do bloco TLS da imagem.

## Pontes Win32 → Bionic (`runtime/urmrt/win32`)

Registro por nome em tempo de execução. Cada `IMP_<dll>_<nome>` resolve uma vez para a ponte. Sem ponte, `missing_import` aborta com `dll!nome`. Nada devolve sucesso artificial.

| Área | Implementado |
| --- | --- |
| Arquivos | CreateFileW, Read/WriteFile (com OVERLAPPED de offset), ponteiro de arquivo, tamanho, atributos, FindFirst/NextFile, mapeamento de arquivos, diretórios, caminhos. |
| Memória | VirtualAlloc/Free/Query, Heap*, GlobalAlloc (só fixa). VirtualQuery lê `/proc/self/maps`, mas limita RegionSize à alocação que contém o endereço, ao início da próxima alocação conhecida e ao fim da imagem (arredondado para página), como no Windows. Pilhas guest, TEB, PEB e TLS são registrados com `vm_note_allocation` (V18; o Boehm usa RegionSize como extensão da pilha). Diagnóstico opcional: `setprop debug.urm.vmtrace 1` registra VirtualAlloc/Free/limites de VirtualQuery e instala um logger de SIGSEGV encadeado ao handler anterior. |
| Sincronização | CRITICAL_SECTION (mutex recursivo), SRWLOCK, CONDITION_VARIABLE, eventos e WaitForSingleObject(Ex) para eventos e threads. |
| Threads | CreateThread (inclusive suspensa), DuplicateHandle, SuspendThread/ResumeThread por sinal (para o GC), GetThreadContext, TLS Alloc/Get/Set. |
| Tempo e locale | QPC (ns), FILETIME, fuso horário, code pages (UTF-8 e Latin-1), MultiByte/WideChar, LCMapString, CompareString, GetStringType, en-US. |
| Exceções e unwind | RtlLookupFunctionEntry (`.pdata`), RtlVirtualUnwind (UNWIND_INFO completo, encadeado, com detecção de epílogo), RtlCaptureContext, RtlCaptureStackBackTrace, RtlPcToFileHeader. |
| baselib.dll | Semáforos do sistema, id de thread, yield. `DynamicLibrary_OpenUtf16/GetFunction/Close` e `ErrorState_Explain` seguem os cabeçalhos oficiais (ErrorState: `code` em +0x28; FailedToOpenDynamicLibrary 0x06000000; FunctionNotFound 0x06000001; InvalidArgument 0x01000003). DLLs Windows com ponte (kernel32, ws2_32, bcrypt…) resolvem para as pontes; plugins nativos sem build Android → `FailedToOpenDynamicLibrary` (o il2cpp lança `DllNotFoundException`, como no Windows). |
| bcrypt.dll | `BCryptGenRandom` (getrandom; exige `BCRYPT_USE_SYSTEM_PREFERRED_RNG` ou um handle de algoritmo). |
| ws2_32.dll | Winsock completo não sobreposto (socket…select/WSAPoll, getaddrinfo no layout ADDRINFOA, opções mapeadas, erros WSAE*). |
| Exceções SEH/C++ | RaiseException → despacho por frames (`virtual_unwind`) → handlers de linguagem; RtlUnwindEx com consolidação. Retomada só em pontos de continuação traduzidos: LEA para o interior da função, continuações FH4 (`ehmeta.py`) e alvos `__except` de `__C_specific_handler`. |
| Outros | ole32 (contagem de apartamento, CoTaskMem), BSTR, CryptGenRandom (`getrandom`), GetUserNameW, MessageBoxA só com MB_OK (vai para o log; com escolha, aborta), dbghelp (indisponível, retorna FALSE). |

**Ainda não implementado (falha explícita):**
- IPHLPAPI e Winsock sobreposto (OVERLAPPED).
- SHGetFolderPath, SafeArray e as funções de janela da USER32.
- `Baselib_DynamicLibrary_FromNativeHandle`.
- Plugins fora da lista de pontes tipadas continuam dependentes de uma integração de ABI e plataforma.

### Plugins nativos e trace de ciclo de vida

- `--native-plugins` inclui as builds locais de NanoSockets, libopus e libfvad. O Baselib primeiro verifica o `dlopen`. A consulta exige um export ELF e um thunk Win64. Bibliotecas e exports indisponíveis continuam produzindo erros de carregamento e resolução.
- NanoSockets copia os 18 bytes de endereço Win64 para armazenamento alinhado no host. O adaptador normaliza timeout de 32 bits, as diferenças de `SetNonBlocking` e `SetDontFragment` e as opções de socket Winsock.
- As pontes de voz cobrem as funções tipadas verificadas. Variádicos Opus sem thunk continuam indisponíveis. A ponte para `opus.dll` tem identidade separada da variante Photon `opus_egpv.dll`.
- Os icalls de `Application.Quit` e de carregamento/descarregamento de cenas registram o evento e continuam pelo fluxo original. O trace de saída inclui RVAs guest para correlação com o GameAssembly.

## Dados do jogo no APK de teste (`tools/urmrc/game_apk.py`)

Tudo trabalha sobre cópias em `work/`; a instalação Steam não é modificada.

- `--retarget`: o campo BuildTarget do cabeçalho dos 20 arquivos serializados passa de 19 para 13; os dados dos objetos ficam como estão.
- `--gfx gles3|vulkan`: `BuildSettings.m_GraphicsAPIs` passa de `[Direct3D11]` para a API pedida. Sem isso, o player Android cai em OpenGL ES 2.0.
- `--textures`: usa o bundle de `urm.bat textures` (DXT1 → ETC2_RGB, DXT5/BC7 → ETC2_RGBA8, BC6H → RGBAHalf, todos os mips). O caminho BC6H decodifica RGB unsigned diretamente para float16 e preenche alfa com 1.
- O bundle de saída é UnityFS com blocos LZ4, como o original.
- O player Unity vem completo, da instalação do editor (Development); `m_AuthToken` não é alterado.

## Validação

`urm.bat test` executa a mesma entrada na DLL original (Windows nativo, SEH, base fixa) e no AArch64 do dispositivo. Compara RAX, RDX, XMM0, XMM1, buffers, `.data` e RSP.
- Casos que falham nativamente são excluídos.
- Casos que dão resultados diferentes entre duas execuções da referência (pilha, IAT ou lixo variam) também são excluídos e contados à parte.

## Shaders Android reconstruídos (`tools/urmrc/shader_android.py`)

Contrato entre o conversor e o player Unity Android 2022.3.62f2 (serialização 202012090). Cada regra foi verificada no corpus do editor (`samples/unity-shadercorpus`) ou no telefone (`tools/urmrc/shader_probe.py`).

- **Programas.** No Android o programa inteiro (vertex + fragment) fica em `progVertex.m_PlayerSubPrograms[3]`. GpuProgramType 4 = GLES3 (texto `#ifdef VERTEX … #ifdef FRAGMENT`); 25 = Vulkan (cabeçalho 0xB0, SMOL-V do fragment e depois do vertex, MD5 do SPIR-V de cada estágio).
- **GLES3 `$Globals`.** Cada estágio é disposto à parte, com arrays apertados. O fragment é listado primeiro, e um parâmetro do vertex cujo offset já está ocupado é descartado. O tamanho do bloco é o fim do primeiro estágio listado. Verificado em 56/56 programas do editor.
- **UBO.** O layout é std140 e o tamanho é o fim do último membro, sem arredondar. Num cbuffer nomeado, a união das variantes de cada estágio é a mesma quando vertex e fragment são compatíveis. Quando não são, o bloco do fragment vira `<nome>_urm_fs`.
- **Vulkan, set 0:**
  - **Texturas.** Quando toda textura é amostrada só com o próprio `sampler<Nome>`, vira combined image sampler (campo sampler 0xFFFFFFFF). Caso contrário, as texturas vêm primeiro e depois os samplers.
  - **Samplers inline.** Viram records kind 4 `{bind = estágio<<24 | set<<16 | binding, state}`.
  - **Storage buffers read-only.** Viram records kind 2 `{index = estágio<<24 | set<<16 | binding, flags = 1}`, com o binding do HLSLcc. Buffers graváveis e images são recusados.
- **Vulkan, demais regras:**
  - UBOs ficam no set 1.
  - Os bits de estágio são vertex 0x04 e fragment 0x08.
  - A constante de especialização `UNITY_RUNTIME_INSTANCING_ARRAY_SIZE` vai no bloco sem nome, com offset `estágio<<24 | constant_id`.
- **Parâmetros comuns do pass** (`progVertex.m_CommonParameters.m_ConstantBuffers`, `m_IsPartialCB`). Só entra um cbuffer declarado por todos os programas do pass, com tamanho idêntico em todos. Se algum programa não declara o cbuffer, o player marca o shader inteiro como "not supported" (medido com `Unlit/Texture`).
- **Variantes excluídas.** São contadas à parte (`Excluded`) e ficam fora do shader:
  - GLES3 com extensão de OpenGL desktop (`GL_AMD_vertex_shader_layer` em `STEREO_INSTANCING_ON`);
  - GLES3 com storage buffer (o editor também omite).
- **Incompatíveis.** O motivo fica registrado em `android_<lote>_incompatible.json`, e nenhuma variante é preenchida com um programa substituto.
- **Validação.** Gerar GLSL ou SPIR-V não conta como conversão. Um shader só é dado como equivalente quando renderiza no telefone dentro da tolerância de 4 níveis por canal em relação ao D3D11. Diferenças de convenção (profundidade sem Z invertido no GLES3) são reportadas como categoria própria, não como equivalência.

### Funções variádicas de plugins (`w32_native_plugins.cpp`)

No Win64 uma chamada variádica é uma chamada comum: o C# do jogo declara `opus_*_ctl` com assinatura fixa e passa o 3º argumento em R8. No AAPCS64 o argumento variádico precisa ser passado com o tipo real. A ponte decide o tipo pelo request, seguindo a convenção do `opus_defines.h`:
- 4000–4099 par: `opus_int32` por valor;
- 4000–4099 ímpar: ponteiro de 32 bits;
- 4028: nenhum argumento;
- outros requests: não são encaminhados e retornam `OPUS_UNIMPLEMENTED` (−5) com mensagem em stderr.

Um export sem ponte continua resultando em `FunctionNotFound` (0x06000001) no Baselib, e nunca num ponteiro AArch64 cru.

## Artefatos e sondas V10

- `shaders apply-astc-hdr` aplica as árvores Android sobre o bundle ASTC HDR e confere o SHA-256 dos objetos de textura e Shader após reabrir o resultado. O APK ASTC tem arquivo próprio, com a mesma identidade Android do APK RGBAHalf. `launch --astc-hdr` consulta a capacidade Vulkan do aparelho antes de instalar uma das variantes.
- `shaders probe-coverage` registra arquivo serializado e PathID, prioriza variantes disponíveis em Vulkan e GLES3 e considera os conjuntos de keywords dos materiais. Cor igual à limpeza e sem escrita de profundidade deixa o caso pendente. O leitor rejeita buffers com comprimento incorreto ou valores não finitos.
- `plugins --device` exercita os thunks por Baselib, endereços NanoSockets de 18 bytes, UDP, Opus variádico e libfvad. `plugins --audio` resolve AAudio dinamicamente e exercita captura e reprodução por callbacks. Se a captura falhar, o teste ainda pode usar tom sintético para exercitar a saída e retorna erro para o teste completo.
- `profile --game-dir DIR --report-dir DIR` descobre a pasta de dados pela metadata IL2CPP, aceita `--data-dir` e grava relatórios de Unity, PE, metadata, plugins e assets. A análise detalhada de objetos serializados cobre o layout Unity 2022.3 em arquivos soltos ou em `data.unity3d`. Configurações de compilação e do APK continuam específicas de cada jogo.

## Validação e empacotamento V11

- A sonda de Character_V2 liga `CharacterRampAtlas` com seu formato, dados e sampler originais. O controle sintético usa Point + Clamp para a comparação. Point + Repeat no limite U/V é mantido como controle negativo separado.
- `probe-divergences` permite fixar o tempo dos shaders URP e legados. `probe-special` usa projeção em perspectiva e seleciona passes adicionais dos objetos que não escreveram cor no lote V10. A aceitação do passe, a escrita em cor/profundidade e a equivalência são medidas separadamente.
- `gameapk --astc-hdr --lz4hc` gera um APK separado e usa LZ4HC nos blocos internos UnityFS. Os registros continuam usando o codec LZ4. O stream descomprimido e o diretório dos nós foram verificados contra a variante ASTC da V10. As bibliotecas e a imagem PE mantêm o mesmo conteúdo.
- A amostra mobile usa EnhancedTouch, deadzone radial e ações do Input System em um dispositivo virtual dedicado. Os bindings físicos da amostra continuam no mesmo mapa. A adaptação não altera o Input System nem a titularidade do APK do jogo.

## Trigonometria de referência D3D11 (V12, opcional)

- O D3D11 não define a precisão de `sin`/`cos` fora de [−100π, 100π]. A GPU de referência (NVIDIA RTX 5050, D3D11) calcula `sin(x) = sin(2π·fract(RZ(x·fl32(1/2π))))`, em que RZ é o produto fp32 arredondado para zero. Esse modelo ficou a no máximo 3,3e-7 dos 131.072 valores medidos. O Mali-G720 reduz o argumento de outro jeito: erro de até 6,5e-4 em |x| até 23.040, contra 2,4e-3 da NVIDIA.
- Com `URM_D3D_TRIG=1`, `shader_android.d3d_trig` troca `sin(`/`cos(` do GLSL gerado por `urm_sin`/`urm_cos`, nos dois backends:
  - o produto RZ é calculado exatamente com produtos parciais inteiros de 12 bits (sem `fma`, válido em ESSL 3.00 e GLSL 4.50);
  - o seno da fração de volta usa polinômios de Taylor de grau 13/14 em um quarto de período.
- Sem a variável, o GLSL do HLSLcc não muda. A opção reproduz o comportamento de um fornecedor de GPU específico e não a semântica da linguagem; GPUs D3D11 de outros fornecedores produzem outro campo de ruído. Seu custo de GPU ainda não foi medido.

Custo medido (V17, `urm.bat trig-cost`): cerca de 0,35 a 0,40 ms por chamada de `sin` em tela cheia no Mali-G720 (2712×1220), de 1,8 a 3× por pixel nos shaders de ruído. Por isso a opção fica desligada no APK.

## NaN em operações SSE (V14)

- **Prioridade de operandos.** `urm::fadd`, `fsub`, `fmul`, `fdiv` (escalares e por lane em `addps` e similares) seguem a regra do x86 (Intel SDM vol. 1, tabela 4-7). Se o resultado é NaN, retorna o primeiro operando silenciado quando ele é NaN; senão, o segundo silenciado quando ele é NaN; senão, o NaN indefinido `0xFFC00000` / `0xFFF8000000000000`. O AArch64 daria prioridade a um SNaN em qualquer posição.
- **Recíprocos aproximados.** `rcpss`, `rsqrtss`, `rcpps` e `rsqrtps` não são modelados. Os bits dependem do fabricante da CPU, então o lifter emite `urm::unsupported`. O GameAssembly não tem nenhuma dessas instruções.
- **Verificação.** Os pontos acima são verificados pela suíte `v8_fpedge` (`urm.bat test`).

## Entrada móvel (V15)

- **Princípio.** A camada de toque não cria, renomeia nem refaz bindings das ações. Ela alimenta dispositivos virtuais do próprio Input System 1.7.0 do jogo (`Gamepad` "URMTouchGamepad", `Keyboard` "URMTouchKeyboard") nos caminhos de controle que o asset original `UniversalInputActions` já usa.
- **Layout.** Controles do gamepad virtual e as ações do jogo ligadas a eles (lista lida do asset):

| Controle de toque | Caminho alimentado | Ações do jogo ligadas a esse caminho |
| --- | --- | --- |
| Analógico esquerdo | `<Gamepad>/leftStick` | Locomotion, GamepadNav, NonRebindableBindings |
| Arrasto à direita da tela | `<Gamepad>/rightStick` | Turn, GamepadNavCursor, NonRebindableBindings |
| Botão A / B / X / Y | `buttonSouth` / `buttonEast` / `buttonWest` / `buttonNorth` | SabotageFour/Three/Two/One, GamepadUISouth/East/West/North, CloseMenu (B) |
| Gatilho direito | `rightTrigger` | TargetedActionLeft, InteractLeft, GamepadUIRightTrigger, GamepadFloatInputs |
| Gatilho esquerdo | `leftTrigger` | Ability 2, DebugMenu, GamepadUILeftTrigger, GamepadFloatInputs |
| Ombro direito / esquerdo | `rightShoulder` / `leftShoulder` | Gesture / Sneak, GamepadUIRightBumper/LeftBumper |
| Direcional | `dpad/up`, `right`, `down`, `left` | GestureOne…Four, GamepadUIDpad*, GamepadNav |
| Start / Select | `start` / `select` | Settings Menu, CloseMenu, GamepadUIStart / MinimapLeft, GamepadUISelect |
| Pressionar analógico esquerdo / direito | `leftStickPress` / `rightStickPress` | PlayerListLeft, EOSDebugMenu, GamepadUILeftStick / QuickChatLeft, GamepadUIRightStick |
| Tecla de microfone | `<Keyboard>/m` | SelfMute |
| Falar (segurar) | `<Keyboard>/space` | PushToTalk |

- **Fora do móvel.** 13 ações só têm bindings de controle XR (IsTracked*, ThumbsUp*, Point*, ContextualInteract*, *Right). Uma ação não tem binding (InputReleasedChecker). Nenhuma recebe substituto.
- **Validação.** `urm.bat input-mapping` mede no POCO, de forma isolada, as 99 entradas por dispositivo virtual do asset real.

## Ação nativa no GameNative experimental (V19.7)

- **Variante.** Só existe com `-PunityrecompExperimental=true`. Pacote `dev.unityrecomp.mobile.gamenative`, `BuildConfig.UNITYRECOMP_EXPERIMENTAL = true`. Sem a flag, a árvore gera o `app.gamenative` original sem nenhuma diferença de comportamento.
- **Componentes proprietários excluídos.** Ficam fora do APK `libsteambootstrap.so` e `libkgslshim.so` (`packaging.jniLibs.excludes`), além de `redirect.tzst`, `libredirect-bionic-wx.so` e `libredirect-bionic-wx-minimal.so` (`androidResources.ignoreAssetsPatterns`). A exclusão segue a seção "Separability" do `THIRD_PARTY_NOTICES` do upstream. Os helpers de launcher baixados em execução não fazem parte da árvore. Consequência documentada pelo upstream: o caminho Windows (Wine/Box64/FEX) perde compatibilidade no Android 15+, e o Real Steam do GameNative fica indisponível nessa variante.
- **Condição de exibição.** Ação visível somente para `STEAM_3168600` quando o PackageManager encontra `dev.unityrecomp.mobile.unityprobe` com o certificado SHA-256 `816505ca…bc53` e as entradas do APK V18 (`global-metadata.dat` 19797240 B / CRC `0xab1e182b`, `lib/arm64-v8a/libGameAssemblyPE.so` 82336768 B / CRC `0x178080dd`, `libil2cpp.so` presente). Fora dessas condições, a tela é a original.
- **Lançamento.** O botão revalida tudo e usa o Intent de lançamento do pacote, aceito só quando o componente resolvido é exatamente `com.unity3d.player.UnityPlayerActivity`. Não instala, não importa e não copia o APK. Não repassa token, conta, SteamID nem variável `SB_*`. O jogo executa sua própria verificação de titularidade sem alteração. Sem Steamworks no Android, o resultado esperado é `EntitlementFailure → Application.Quit`.
- **Falha.** Se a revalidação falhar, aparece a mensagem `unityrecomp_native_unavailable` pelo `SnackbarManager` e nada é iniciado.
- **Windows preservado.** O handler original do botão Windows fica intacto.

## Pilhas nativas como raízes do coletor (V20, `win32/w32_kernel32.cpp`)

No Windows, o Boehm do GameAssembly varre a pilha nativa, que é a mesma do código da Unity. No Android, a libunity roda na pilha AArch64 do host, separada da pilha guest. Contrato:

- **Instalação:** na primeira `SuspendThread` (início do stop-world), `install_host_roots` confere os bytes das instruções:
  - `GC_push_roots` em `0x40611f` (`mov rax,[rip+0x46c12da]`);
  - push de mark stack em `0x405fb8`.

  Se os bytes conferem, encadeia uma ponte em `GC_push_other_roots` (`0x4ac7400`). Se não conferem, registra que as pilhas nativas **não** são raízes e não altera nada.
- **Ponte `push_host_roots`:**
  1. Salva os registradores callee-saved com `setjmp`.
  2. Empilha `[sp, topo]` da thread coletora.
  3. Empilha `[sp no handler de suspensão, topo]` de cada thread suspensa: `ThreadInfo::host_sp`, com limites de `pthread_getattr_np`.
  4. Segue para o hook original como tail call.
- **Entradas:** cada entrada é um descritor `GC_DS_LENGTH` em `GC_mark_stack_top` (`0x4ae86c8`), com limite em `0x4ae86c0`. Se a pilha de marcação estiver cheia, registra no log e não estoura.

## Winsock `IP_DONTFRAGMENT` (V20, `win32/w32_ws2.cpp`)

| Winsock | Android | Conversão de valor |
|---|---|---|
| `IPPROTO_IP` 14 (bool) | `IP_MTU_DISCOVER` | 1 → `IP_PMTUDISC_DO`, 0 → `IP_PMTUDISC_DONT`; leitura: DO/PROBE → 1 |
| `IPPROTO_IPV6` 14 | `IPV6_DONTFRAG` | bool, sem conversão |

## Pré-rotação Vulkan (V20, `tools/urmrc/game_apk.py`)

`patch_vulkan_pretransform` reescreve, com o mesmo tamanho, `PlayerSettings.vulkanEnablePreTransform` de 1 para 0. Só se aplica com `--gfx vulkan`. O campo é localizado pelos vizinhos (`vulkanNumSwapchainBuffers=3`, `0,1,0,1`), que precisam ocorrer exatamente uma vez no objeto PlayerSettings. Motivo: os shaders vêm do Windows e não aplicam a pré-rotação. Com o bool em 0, o compositor do Android faz a rotação.

## Ponte EOS (V20, `win32/w32_eos.cpp`, `tools/eos/`)

- **Nome:** `eossdk-win64-shipping.dll`. Os símbolos vêm de `libEOSSDK.so` por `dlsym`. Símbolo ausente cai em `missing_import` (fatal com nome).
- **Tipos:** `decltype(&::EOS_X)` dos headers do SDK Android. Argumentos Win64 por template. Sem struct por valor nem ponto flutuante (garantido por `static_assert`).
- **Callbacks:** ponteiros guest viram trampolins nativos (32 por tipo) que chamam `invoke_guest`.
- **Especiais:**
  - `EOS_Initialize`: `SystemInitializeOptions` passa a ser `EOS_Android_InitializeOptions` (diretórios de arquivos do app).
  - `EOS_Platform_Create`: remove as opções específicas do Windows (RTC e System).
  - Três chamadas de storage: os callbacks das opções são embrulhados.
- **Inalterados:** credenciais, flags e chamadas de autenticação.
- **Verificação:** `tools/eos/layout_check.py` (692 structs e 3050 asserções, MSVC x64 contra clang AArch64).

## Diagnósticos opcionais (V20)

Ficam desligados por padrão. Ligam pelos arquivos em `/storage/emulated/0/Android/data/<pacote>/files/`:

- **`urm_trace_eh`:**
  - exceções C++/gerenciadas com pilha simbolizada;
  - `urm_methods.txt` (RVA e método) e `urm_fields.txt` (layout das classes `SG.*`);
  - pilha de quem registrou "error" no Debug.Log;
  - `class lookup miss` do `il2cpp_class_from_name` (fora das sondagens dos módulos da engine).
- **`urm_segv_diag`:** em SIGSEGV, registra mapas de memória, registradores guest e classe/objeto apontado por registradores e pela pilha guest; depois repassa o sinal ao handler anterior.

## Módulos recompilados (V20.1, `urm_modules.cpp`)

- **O que são.** DLLs Windows do jogo traduzidas como o GameAssembly e ligadas ao `libil2cpp.so`.
  - O código gerado fica em `namespace m_<id>`, com base própria (`URM_IMAGE_BASE`), e o descritor em `module_desc.cpp`.
  - O PE original vai ao lado como `lib<...>PE.so`, como dados (nunca executável).
- **Carga (semântica do loader do Windows).**
  1. Mapear e relocar.
  2. Ligar o IAT. Imports de outros módulos recompilados carregam esses módulos antes e recebem o endereço real do export (código ou dado). Os demais vão para o `IMP_*`, que resolve a ponte Win32 ou falha alto com o nome.
  3. Dar ao módulo um índice TLS próprio (o GameAssembly usa o 0) e um bloco TLS em toda thread existente e nova.
  4. Rodar os callbacks TLS e o `DllMain(PROCESS_ATTACH)`. Threads novas recebem `THREAD_ATTACH`, salvo `DisableThreadLibraryCalls`.
- **API sets.** `api-ms-win-crt-*` vai para o `ucrtbase.dll`. `api-ms-win-core-*` vai para as pontes de kernel32, kernelbase, ntdll e advapi32.
- **Exceções.** `.pdata`, `ImageBase`, handlers e pontos de retomada vêm do módulo que contém o pc. O `GuestResume` leva `base`, e o frame traduzido só o captura se `base == B`.
- **Entradas do jogo.** `LoadLibrary*`, `GetModuleHandle*`, `GetProcAddress` e `Baselib_DynamicLibrary_Open/GetFunction` (P/Invoke) usam o módulo recompilado quando ele está no build (`--modules`).
- **Caminhos Windows.** O sistema de arquivos Android é o drive `Z:` (convenção Wine).
  - `GetCurrentDirectoryW` devolve `Z:\<cwd>`.
  - `host_path` mapeia `Z:\x` para `/x`.
  - `GetFullPathNameW` mantém o drive quando a entrada o tem ou é relativa.
- **Pontes novas (V20.1).**
  - FLS por thread: callbacks no `FlsFree` e no fim da thread; sem fibras.
  - `InitOnceExecuteOnce`.
  - Uma variável de condição única para CS e SRW (`SleepConditionVariableSRW`).
  - `WaitForMultipleObjects`, por polling de 1 ms sobre eventos e threads.
  - Pool de threads: work e timer.
  - Conversões de tempo e fuso horário local.
  - Consultas de memória e processo (`/proc`, `sysinfo`, `getrusage`).
  - `VerifyVersionInfoW` contra a versão 10.0.19045.
  - Arquivos: `CreateFileA`, `FindFirstFileW`, `GetFileInformationByHandle`, `SetFileTime`, `GetFinalPathNameByHandleW` e outras.
  - `VirtualProtect`.

### Fim de thread, processo e TLS do sistema (V20.1)

- **Fim de thread.** `ExitThread` e `FreeLibraryAndExitThread` desenrolam a thread com a exceção interna `GuestThreadExit`. `OpenThread` usa o registro de tids.
- **PEB.** `ProcessParameters` aponta para um bloco normalizado, com `ImagePathName` e `CommandLine` iguais aos de `GetModuleFileNameW` e `GetCommandLineW`.
- **Certificados.** A loja ROOT do `crypt32` expõe as CAs do Android.
- **SSPI/Schannel.** Cliente TLS 1.2/1.3 sobre o `SSLEngine` do Android (`w32_schannel.cpp`). Valida sempre a cadeia e o nome do servidor, mesmo que o chamador peça o contrário. Sem papel de servidor nem certificado de cliente.
- **Ponteiros.** O código recompilado supõe os 16 bits altos zerados, como no Windows. O APK precisa de `android:allowNativeHeapPointerTagging="false"`.

## Tabelas de `switch` (V21, `tools/urmrc/decode.py`)

- O limite do índice vale no ponto em que ele foi copiado. Entre a cópia e a leitura da tabela, o registrador de origem pode já ter outro valor.
- Sem limite confiável, a tabela é lida até a primeira entrada fora da função. Destinos a mais são inofensivos; um destino a menos encerra o jogo em `bad_jump`.
