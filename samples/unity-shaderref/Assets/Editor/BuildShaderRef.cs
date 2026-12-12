using System;
using System.IO;
using UnityEditor;
using UnityEditor.Android;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.Rendering;

// Builds the reference shader into AssetBundles (type trees included) for the two platforms the graphics
// recompilation pipeline compares: StandaloneWindows64 (D3D11) and Android (OpenGLES3 + Vulkan).
public static class BuildShaderRef
{
    static void Bundle(BuildTarget target, string dir)
    {
        Directory.CreateDirectory(dir);
        var build = new AssetBundleBuild
        {
            assetBundleName = "refshader",
            assetNames = new[] { "Assets/RefUnlit.shader" }
        };
        var manifest = BuildPipeline.BuildAssetBundles(dir, new[] { build },
            BuildAssetBundleOptions.UncompressedAssetBundle | BuildAssetBundleOptions.ForceRebuildAssetBundle, target);
        if (manifest == null) throw new Exception("AssetBundle build failed for " + target);
    }

    public static void Windows()
    {
        PlayerSettings.SetUseDefaultGraphicsAPIs(BuildTarget.StandaloneWindows64, false);
        PlayerSettings.SetGraphicsAPIs(BuildTarget.StandaloneWindows64, new[] { GraphicsDeviceType.Direct3D11 });
        Bundle(BuildTarget.StandaloneWindows64, Environment.GetEnvironmentVariable("URM_OUT") + "/win64");
    }

    public static void Android()
    {
        PlayerSettings.SetUseDefaultGraphicsAPIs(BuildTarget.Android, false);
        PlayerSettings.SetGraphicsAPIs(BuildTarget.Android, new[] { GraphicsDeviceType.OpenGLES3, GraphicsDeviceType.Vulkan });
        Bundle(BuildTarget.Android, Environment.GetEnvironmentVariable("URM_OUT") + "/android");
    }

    public static void AndroidRenderProbe()
    {
        const BuildTarget target = BuildTarget.Android;
        AndroidExternalToolsSettings.sdkRootPath = Environment.GetEnvironmentVariable("ANDROID_SDK_ROOT");
        AndroidExternalToolsSettings.ndkRootPath = Environment.GetEnvironmentVariable("ANDROID_NDK_HOME");
        AndroidExternalToolsSettings.jdkRootPath = Environment.GetEnvironmentVariable("JAVA_HOME");
        PlayerSettings.SetUseDefaultGraphicsAPIs(target, false);
        bool vulkan = Environment.GetEnvironmentVariable("URM_SHADER_BACKEND") == "vulkan";
        PlayerSettings.SetGraphicsAPIs(target, new[] { vulkan ? GraphicsDeviceType.Vulkan : GraphicsDeviceType.OpenGLES3 });
        PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "dev.unityrecomp.mobile.shaderref");
        PlayerSettings.SetScriptingBackend(BuildTargetGroup.Android, ScriptingImplementation.IL2CPP);
        PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARM64;
        PlayerSettings.Android.minSdkVersion = AndroidSdkVersions.AndroidApiLevel23;
        PlayerSettings.Android.targetSdkVersion = AndroidSdkVersions.AndroidApiLevel34;
        PlayerSettings.Android.useCustomKeystore = false;
        PlayerSettings.colorSpace = ColorSpace.Linear;
        var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene);
        const string path = "Assets/ShaderRenderProbe.unity";
        if (!EditorSceneManager.SaveScene(scene, path))
            throw new Exception("Could not save the render probe scene");
        var report = BuildPipeline.BuildPlayer(new[] { path }, Environment.GetEnvironmentVariable("URM_SHADER_APK"),
                                              target, BuildOptions.Development);
        if (report.summary.result != UnityEditor.Build.Reporting.BuildResult.Succeeded)
            throw new Exception("Shader render probe build failed");
    }
}
