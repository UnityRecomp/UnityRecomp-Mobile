using System;
using UnityEditor;
using UnityEditor.Android;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.Rendering;

public static class BuildProbe
{
    public static void Android()
    {
        AndroidExternalToolsSettings.sdkRootPath = Environment.GetEnvironmentVariable("URM_SDK");
        AndroidExternalToolsSettings.ndkRootPath = Environment.GetEnvironmentVariable("URM_NDK");
        AndroidExternalToolsSettings.jdkRootPath = Environment.GetEnvironmentVariable("URM_JDK");

        var plugin = (PluginImporter)AssetImporter.GetAtPath("Assets/Plugins/Android/arm64-v8a/liburmprobe.so");
        plugin.SetCompatibleWithAnyPlatform(false);
        plugin.SetCompatibleWithPlatform(BuildTarget.Android, true);
        plugin.SetPlatformData(BuildTarget.Android, "CPU", "ARM64");
        plugin.SaveAndReimport();

        var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene);
        var cameraObject = new GameObject("Camera");
        cameraObject.tag = "MainCamera";
        var camera = cameraObject.AddComponent<Camera>();
        cameraObject.transform.SetPositionAndRotation(new Vector3(0, 1.3f, -6f), Quaternion.Euler(10f, 0f, 0f));
        camera.clearFlags = CameraClearFlags.SolidColor;
        camera.backgroundColor = new Color(0.04f, 0.09f, 0.16f);

        var display = new GameObject("Display Camera").AddComponent<Camera>();
        display.depth = -1;
        display.cullingMask = 0;
        display.clearFlags = CameraClearFlags.SolidColor;
        display.backgroundColor = Color.black;

        var cube = GameObject.CreatePrimitive(PrimitiveType.Cube);
        cube.transform.rotation = Quaternion.Euler(20f, 35f, 0f);
        var material = AssetDatabase.LoadAssetAtPath<Material>("Assets/Probe.mat");
        if (material == null)
        {
            material = new Material(Shader.Find("Standard")) { color = new Color(0.12f, 0.75f, 0.88f) };
            AssetDatabase.CreateAsset(material, "Assets/Probe.mat");
        }
        cube.GetComponent<Renderer>().sharedMaterial = material;
        cube.AddComponent<ProbeScene>();
        var lamp = new GameObject("Directional light");
        lamp.transform.rotation = Quaternion.Euler(50f, -25f, 0f);
        lamp.AddComponent<Light>().type = LightType.Directional;

        const string scenePath = "Assets/Probe.unity";
        EditorSceneManager.SaveScene(scene, scenePath);
        PlayerSettings.companyName = "UnityRecomp Mobile";
        PlayerSettings.productName = "URM Unity Probe";
        PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "dev.unityrecomp.mobile.unityprobe");
        PlayerSettings.SetScriptingBackend(BuildTargetGroup.Android, ScriptingImplementation.IL2CPP);
        PlayerSettings.SetUseDefaultGraphicsAPIs(BuildTarget.Android, false);
        PlayerSettings.SetGraphicsAPIs(BuildTarget.Android, new[] { GraphicsDeviceType.OpenGLES3 });
        PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARM64;
        PlayerSettings.Android.minSdkVersion = AndroidSdkVersions.AndroidApiLevel23;
        PlayerSettings.Android.targetSdkVersion = AndroidSdkVersions.AndroidApiLevel34;
        PlayerSettings.defaultInterfaceOrientation = UIOrientation.LandscapeLeft;
        PlayerSettings.Android.useCustomKeystore = false;

        var report = BuildPipeline.BuildPlayer(new BuildPlayerOptions
        {
            scenes = new[] { scenePath },
            locationPathName = Environment.GetEnvironmentVariable("URM_UNITY_APK"),
            target = BuildTarget.Android,
            options = BuildOptions.Development
        });
        if (report.summary.result != BuildResult.Succeeded)
            throw new Exception($"Unity Android build failed: {report.summary.result}, errors={report.summary.totalErrors}");
        Debug.Log($"URM Unity build completed: {report.summary.outputPath}");
    }
}
