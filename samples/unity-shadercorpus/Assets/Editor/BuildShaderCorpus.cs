using System;
using System.IO;
using System.Linq;
using UnityEditor;
using UnityEngine;
using UnityEngine.Rendering;
using UnityEngine.Rendering.Universal;

// Builds the reference corpus into AssetBundles (type trees included) for StandaloneWindows64 (D3D11)
// and Android (OpenGLES3 + Vulkan). URM_OUT selects the output folder.
public static class BuildShaderCorpus
{
    static readonly string[] Assets =
    {
        "Assets/Corpus/Features.shader",
        "Packages/com.unity.render-pipelines.universal/Shaders/Unlit.shader",
        "Packages/com.unity.render-pipelines.universal/Shaders/Particles/ParticlesUnlit.shader",
        "Packages/com.unity.render-pipelines.universal/Shaders/Lit.shader",
    };

    // URP subshaders are only kept when a URP asset is the active pipeline (the game uses URP).
    static void ActivateUrp()
    {
        const string path = "Assets/CorpusURP.asset";
        var asset = AssetDatabase.LoadAssetAtPath<UniversalRenderPipelineAsset>(path);
        if (asset == null)
        {
            asset = UniversalRenderPipelineAsset.Create();
            AssetDatabase.CreateAsset(asset, path);
            AssetDatabase.SaveAssets();
        }
        GraphicsSettings.defaultRenderPipeline = asset;
        QualitySettings.renderPipeline = asset;
        // Keep the INSTANCING_ON variants (oracle for the instanced constant-buffer layouts): 2 = Keep All.
        var settings = new SerializedObject(AssetDatabase.LoadAssetAtPath<GraphicsSettings>("ProjectSettings/GraphicsSettings.asset"));
        var stripping = settings.FindProperty("m_InstancingStripping");
        if (stripping == null) throw new Exception("m_InstancingStripping not found");
        stripping.intValue = 2;
        settings.ApplyModifiedPropertiesWithoutUndo();
    }

    static void Bundle(BuildTarget target, string dir)
    {
        Directory.CreateDirectory(dir);
        ActivateUrp();
        var build = new AssetBundleBuild { assetBundleName = "corpus", assetNames = Assets };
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
}
