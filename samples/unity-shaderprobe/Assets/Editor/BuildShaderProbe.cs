using System;
using System.IO;
using UnityEditor;
using UnityEditor.Android;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.Rendering;
using UnityEngine.Rendering.Universal;

// Builds the generic shader render probe: container AssetBundles (one Shader object whose type tree
// shader_probe.py replaces) for Windows and Android, and the Android player (OpenGL ES 3 + Vulkan, chosen at
// launch with -force-gles30 / -force-vulkan). The D3D11 reference is rendered by this editor in batch mode
// (WindowsRender) with the same ProbeRenderer code: the installed editor has no Windows player binaries.
// URP is the active pipeline, as in the game.
public static class BuildShaderProbe
{
    static string Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrEmpty(value)) throw new Exception(name + " is not set");
        return value;
    }

    static void ActivateUrp()
    {
        const string path = "Assets/ProbeURP.asset";
        var asset = AssetDatabase.LoadAssetAtPath<UniversalRenderPipelineAsset>(path);
        if (asset == null || asset.scriptableRenderer == null)
        {
            var renderer = ScriptableObject.CreateInstance<UniversalRendererData>();
            AssetDatabase.CreateAsset(renderer, "Assets/ProbeURPRenderer.asset");
            asset = UniversalRenderPipelineAsset.Create(renderer);
            AssetDatabase.DeleteAsset(path);
            AssetDatabase.CreateAsset(asset, path);
            AssetDatabase.SaveAssets();
        }
        GraphicsSettings.defaultRenderPipeline = asset;
        QualitySettings.renderPipeline = asset;
    }

    static string Scene()
    {
        const string path = "Assets/ShaderProbe.unity";
        var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene);
        if (!EditorSceneManager.SaveScene(scene, path)) throw new Exception("Could not save the probe scene");
        return path;
    }

    static void DiagnosticAssets()
    {
        const string postProcessPath = "Packages/com.unity.render-pipelines.universal/Runtime/Data/PostProcessData.asset";
        var renderer = AssetDatabase.LoadAssetAtPath<UniversalRendererData>("Assets/ProbeURPRenderer.asset");
        renderer.postProcessData = AssetDatabase.LoadAssetAtPath<PostProcessData>(postProcessPath);
        if (renderer.postProcessData == null) throw new Exception("URP post-processing data unavailable");
        EditorUtility.SetDirty(renderer);
        const string normalPath = "Assets/Resources/URMDiagnosticNormal.asset";
        var normal = AssetDatabase.LoadAssetAtPath<Texture2D>(normalPath);
        if (normal == null)
        {
            normal = Diagnostics.CreateNormalMap();
            AssetDatabase.CreateAsset(normal, normalPath);
        }
        foreach (var kind in new[] { "", "Normal", "Glow", "Glass" })
        {
            string path = "Assets/Resources/URMDiagnosticLit" + kind + ".mat";
            var lit = AssetDatabase.LoadAssetAtPath<Material>(path);
            if (lit == null)
            {
                lit = new Material(Shader.Find("Universal Render Pipeline/Lit"));
                AssetDatabase.CreateAsset(lit, path);
            }
            if (kind == "Normal")
            {
                lit.SetTexture("_BumpMap", normal);
                lit.enableInstancing = true;
            }
            if (kind == "Glow")
            {
                lit.SetColor("_EmissionColor", new Color(0.08f, 2f, 5.5f));
                lit.globalIlluminationFlags = MaterialGlobalIlluminationFlags.RealtimeEmissive;
            }
            if (kind == "Glass")
            {
                lit.SetFloat("_Surface", 1);
                lit.SetFloat("_BlendModePreserveSpecular", 0);
            }
            BaseShaderGUI.SetMaterialKeywords(lit);
            EditorUtility.SetDirty(lit);
        }
        AssetDatabase.SaveAssets();
    }

    static void Container(BuildTarget target, string dir)
    {
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(dir + "/tex");
        var build = new AssetBundleBuild { assetBundleName = "container", assetNames = new[] { "Assets/ProbeContainer.shader" } };
        var manifest = BuildPipeline.BuildAssetBundles(dir, new[] { build },
            BuildAssetBundleOptions.UncompressedAssetBundle | BuildAssetBundleOptions.ForceRebuildAssetBundle, target);
        if (manifest == null) throw new Exception("container bundle build failed for " + target);
        // Texture container for the HDR lightmap benchmark: one Texture2D whose type tree texture_bench.py
        // replaces with the game's lightmap (RGBAHalf or ASTC HDR).
        const string texPath = "Assets/ProbeTexContainer.asset";
        if (AssetDatabase.LoadAssetAtPath<Texture2D>(texPath) == null)
        {
            var tex = new Texture2D(4, 4, TextureFormat.RGBAHalf, true, true);
            AssetDatabase.CreateAsset(tex, texPath);
            AssetDatabase.SaveAssets();
        }
        var texBuild = new AssetBundleBuild { assetBundleName = "texcontainer", assetNames = new[] { texPath } };
        manifest = BuildPipeline.BuildAssetBundles(dir + "/tex", new[] { texBuild },
            BuildAssetBundleOptions.UncompressedAssetBundle | BuildAssetBundleOptions.ForceRebuildAssetBundle, target);
        if (manifest == null) throw new Exception("texture container bundle build failed for " + target);
        // Mesh container (V12/V13): one Mesh whose type tree shader_validation.py replaces with a game mesh.
        const string meshPath = "Assets/ProbeMeshContainer.asset";
        if (AssetDatabase.LoadAssetAtPath<Mesh>(meshPath) == null)
        {
            var mesh = new Mesh
            {
                vertices = new[] { Vector3.zero, Vector3.right, Vector3.up },
                normals = new[] { Vector3.back, Vector3.back, Vector3.back },
                uv = new[] { Vector2.zero, Vector2.right, Vector2.up },
                triangles = new[] { 0, 1, 2 },
            };
            AssetDatabase.CreateAsset(mesh, meshPath);
            AssetDatabase.SaveAssets();
        }
        Directory.CreateDirectory(dir + "/mesh");
        var meshBuild = new AssetBundleBuild { assetBundleName = "meshcontainer", assetNames = new[] { meshPath } };
        manifest = BuildPipeline.BuildAssetBundles(dir + "/mesh", new[] { meshBuild },
            BuildAssetBundleOptions.UncompressedAssetBundle | BuildAssetBundleOptions.ForceRebuildAssetBundle, target);
        if (manifest == null) throw new Exception("mesh container bundle build failed for " + target);
        // Legacy AnimationClip container (V13): its type tree is replaced with a game clip.
        const string clipPath = "Assets/ProbeClipContainer.anim";
        if (AssetDatabase.LoadAssetAtPath<AnimationClip>(clipPath) == null)
        {
            var clip = new AnimationClip { legacy = true };
            clip.SetCurve("", typeof(Transform), "localPosition.x", AnimationCurve.Linear(0, 0, 1, 1));
            AssetDatabase.CreateAsset(clip, clipPath);
            AssetDatabase.SaveAssets();
        }
        Directory.CreateDirectory(dir + "/clip");
        var clipBuild = new AssetBundleBuild { assetBundleName = "clipcontainer", assetNames = new[] { clipPath } };
        manifest = BuildPipeline.BuildAssetBundles(dir + "/clip", new[] { clipBuild },
            BuildAssetBundleOptions.UncompressedAssetBundle | BuildAssetBundleOptions.ForceRebuildAssetBundle, target);
        if (manifest == null) throw new Exception("clip container bundle build failed for " + target);
    }

    static void Check(BuildReport report)
    {
        if (report.summary.result != BuildResult.Succeeded) throw new Exception("probe player build failed");
    }

    public static void Windows()
    {
        ActivateUrp();
        PlayerSettings.colorSpace = ColorSpace.Linear;
        Container(BuildTarget.StandaloneWindows64, Env("URM_OUT") + "/win64");
    }

    public static void WindowsRender()
    {
        ActivateUrp();
        PlayerSettings.colorSpace = ColorSpace.Linear;
        if (SystemInfo.graphicsDeviceType != GraphicsDeviceType.Direct3D11)
            throw new Exception("D3D11 editor device required, got " + SystemInfo.graphicsDeviceType);
        ProbeRenderer.RunCases(Env("URM_CASES"));
    }

    public static void WindowsNumeric()
    {
        ActivateUrp();
        if (SystemInfo.graphicsDeviceType != GraphicsDeviceType.Direct3D11)
            throw new Exception("D3D11 editor device required, got " + SystemInfo.graphicsDeviceType);
        NumericProbe.Run(Env("URM_CASES"));
    }

    public static void WindowsDiagnostic()
    {
        ActivateUrp();
        DiagnosticAssets();
        if (SystemInfo.graphicsDeviceType != GraphicsDeviceType.Direct3D11)
            throw new Exception("D3D11 editor device required");
        Diagnostics.Windows(Env("URM_CASES"));
    }

    public static void Android()
    {
        const BuildTarget target = BuildTarget.Android;
        ActivateUrp();
        AndroidExternalToolsSettings.sdkRootPath = Env("ANDROID_SDK_ROOT");
        AndroidExternalToolsSettings.ndkRootPath = Env("ANDROID_NDK_HOME");
        AndroidExternalToolsSettings.jdkRootPath = Env("JAVA_HOME");
        PlayerSettings.SetUseDefaultGraphicsAPIs(target, false);
        PlayerSettings.SetGraphicsAPIs(target, new[] { GraphicsDeviceType.OpenGLES3, GraphicsDeviceType.Vulkan });
        PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "dev.unityrecomp.mobile.shaderref");
        PlayerSettings.SetScriptingBackend(BuildTargetGroup.Android, ScriptingImplementation.IL2CPP);
        PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARM64;
        PlayerSettings.Android.minSdkVersion = AndroidSdkVersions.AndroidApiLevel23;
        PlayerSettings.Android.targetSdkVersion = AndroidSdkVersions.AndroidApiLevel34;
        PlayerSettings.Android.useCustomKeystore = false;
        PlayerSettings.colorSpace = ColorSpace.Linear;
        PlayerSettings.defaultInterfaceOrientation = UIOrientation.LandscapeLeft;
        DiagnosticAssets();
        Container(target, Env("URM_OUT") + "/android");
        Check(BuildPipeline.BuildPlayer(new[] { Scene() }, Env("URM_APK"), target, BuildOptions.Development));
    }
}
