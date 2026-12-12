# Install and run on Windows

1. Install Python 3.12 or newer and Visual Studio 2022 Build Tools with **Desktop development with C++**, the x64 MSVC toolchain, MASM and Visual Studio's CMake tools for Windows (including Ninja).
2. Clone the repository, open Command Prompt in the checkout and install the dependencies. Use a short ASCII path for the checkout if a native tool has trouble with long paths.

~~~bat
git clone https://github.com/UnityRecomp/UnityRecomp-Mobile.git
cd UnityRecomp-Mobile
python -m pip install --target deps/python -r requirements.txt
~~~

3. Run `urm.bat setup` if the Unity Hub Android archives are cached under `%APPDATA%\UnityHub\downloads`. If Hub uses another cache or the archives are absent, install or download the modules from Unity and Android and arrange the tools at these paths. Run `urm.bat setup` to check the layout.

| Required tool | Windows file relative to the checkout |
| --- | --- |
| Android NDK r23b (23.1.7779620) | `deps/android-ndk-r23b/source.properties` |
| OpenJDK 11 | `deps/jdk11/bin/java.exe` |
| Android SDK platform 34 | `deps/sdk/platforms/android-34/android.jar` |
| Android SDK Build Tools 34.0.0 | `deps/sdk/build-tools/34.0.0/aapt2.exe` |
| Android SDK platform tools | `deps/sdk/platform-tools/adb.exe` |

Use the official Unity archive and Android SDK manager to obtain the matching components. [Unity Android setup](https://docs.unity3d.com/2022.3/Documentation/Manual/android-sdksetup.html) · [Unity archive](https://unity.com/releases/editor/archive) · [Android SDK Manager](https://developer.android.com/tools/sdkmanager)

## Original native diagnostic

~~~bat
urm.bat translate
urm.bat apk
deps\sdk\platform-tools\adb.exe devices
urm.bat install
deps\sdk\platform-tools\adb.exe shell am start -n dev.unityrecomp.mobile.probe/.MainActivity
urm.bat logs
~~~

Enable USB debugging and authorize the computer on an ARM64 Android device. For multiple devices, pass `--serial` to `install` and `logs`, and use `adb -s SERIAL` for the launch. The app displays an OpenGL ES diagnostic scene and records vector results under `URMProbe`. The APK goes to `out/urm-native-probe-arm64.apk` and uses a local development key.

## Unity diagnostic

Place the licensed Unity **2022.3.62f2** editor with Android Build Support at `deps/unity/2022.3.62f2/Editor/Unity.exe`. Preserve the Android playback engine directory and activate the editor through Unity's licensing flow. Run `urm.bat apk --unity`, `urm.bat install --unity`, open the diagnostic on Android and run `urm.bat logs --unity`. Review `work/unity-probe` and the editor log if the Unity build stops.

## Analyze your own build

Use a Windows x64 Unity IL2CPP build you can analyze locally. `profile` inventories the build, `recomp` analyzes a specific PE image and `coverage` reports the lifter results. Quote paths with spaces. `translate` can also lift small exports that follow its four-integer-argument Win64 contract with integer return in RAX.

~~~bat
urm.bat profile --game-dir "C:\Builds\MyGame" --report-dir "C:\Reports\MyGame"
urm.bat recomp --dll "C:\Builds\MyGame\GameAssembly.dll"
urm.bat coverage
urm.bat translate --pe "C:\Builds\MyFixture.dll" --export MyFunction --out work\MyFunction.cpp
~~~

Use `urm.bat recomp --help` and `urm.bat shaders --help` for the available stages. The full Unity APK harness has inputs and generated mappings specific to its local case study. Porting a new title requires a matching player, compatible plugins, working shader and asset mappings and its own runtime validation.
