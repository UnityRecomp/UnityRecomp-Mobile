using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using UnityEngine;
using UnityEngine.Profiling;
using UnityEngine.Rendering;
using UnityEngine.Rendering.Universal;
using UnityEngine.UI;
using Object = UnityEngine.Object;

public sealed class Diagnostics
{
    public const int Width = 640;
    public const int Height = 360;

    readonly Camera camera;
    readonly Transform actor;
    readonly Transform joint;
    readonly Mesh instanceMesh;
    readonly Material instanceMaterial;
    readonly Matrix4x4[] instances;
    readonly Material floor;
    readonly ParticleSystem particles;
    readonly Light keyLight;
    readonly Light fillLight;
    readonly GameObject glassPanel;
    readonly GameObject glassVisor;
    readonly SkinnedMeshRenderer skin;
    bool blobShadow = true;
    readonly float loadMs;

    Diagnostics(bool interactive)
    {
        var load = Stopwatch.StartNew();
        camera = new GameObject("Diagnostic camera").AddComponent<Camera>();
        camera.clearFlags = CameraClearFlags.SolidColor;
        camera.backgroundColor = new Color(0.018f, 0.03f, 0.06f);
        camera.allowHDR = true;
        camera.fieldOfView = 47;
        camera.aspect = interactive ? (float)Screen.width / Screen.height : (float)Width / Height;
        camera.GetUniversalAdditionalCameraData().renderPostProcessing = true;
        var volume = new GameObject("Bloom volume").AddComponent<Volume>();
        volume.isGlobal = true;
        var profile = ScriptableObject.CreateInstance<VolumeProfile>();
        var bloom = profile.Add<Bloom>(true);
        bloom.threshold.value = 0.8f;
        bloom.intensity.value = 0.45f;
        volume.sharedProfile = profile;

        var sun = new GameObject("Key light").AddComponent<Light>();
        keyLight = sun;
        sun.type = LightType.Directional;
        sun.transform.rotation = Quaternion.Euler(52, -31, 0);
        sun.intensity = 1.5f;
        sun.color = new Color(1f, 0.9f, 0.78f);
        var fill = new GameObject("Engine fill").AddComponent<Light>();
        fillLight = fill;
        fill.type = LightType.Point;
        fill.transform.position = new Vector3(1, 2, 3);
        fill.intensity = 8;
        fill.range = 6;
        fill.color = new Color(0.25f, 0.65f, 1);
        RenderSettings.ambientLight = new Color(0.25f, 0.3f, 0.4f);

        floor = new Material(Resources.Load<Shader>("URMDiagnosticFloor"));
        var lightmap = new Texture2D(64, 64, TextureFormat.RGBAHalf, false, true)
            { wrapMode = TextureWrapMode.Clamp };
        var samples = new Color[64 * 64];
        for (int y = 0; y < 64; y++)
            for (int x = 0; x < 64; x++)
            {
                float light = 0.2f + 2.3f * Mathf.Exp(-((x - 31) * (x - 31) + (y - 36) * (y - 36)) / 630f);
                samples[y * 64 + x] = new Color(light * 0.46f, light * 0.72f, light, 1);
            }
        lightmap.SetPixels(samples);
        lightmap.Apply(false, true);
        floor.SetTexture("_Lightmap", lightmap);
        Primitive(PrimitiveType.Plane, new Vector3(0, 0, 2), new Vector3(2.4f, 1, 2.4f), floor);

        var metal = Lit(new Color(0.18f, 0.39f, 0.51f), "Normal");
        metal.SetFloat("_Metallic", 0.65f);
        metal.SetTexture("_BaseMap", CreateTexture(false));
        var glow = Lit(new Color(0.12f, 0.46f, 0.62f), "Glow");
        for (int i = 0; i < 6; i++)
        {
            float x = i % 2 == 0 ? -4.2f : 4.2f;
            float z = 1f + i / 2 * 2.8f;
            Primitive(PrimitiveType.Cylinder, new Vector3(x, 1.35f, z), new Vector3(0.9f, 1.35f, 0.9f), metal);
            Primitive(PrimitiveType.Sphere, new Vector3(x, 2.6f, z), Vector3.one * 0.62f, glow);
        }
        var turbine = Primitive(PrimitiveType.Cylinder, new Vector3(0, 1.3f, 6.9f), new Vector3(3.5f, 1.4f, 3.5f), metal);
        turbine.transform.rotation = Quaternion.Euler(90, 0, 0);
        Primitive(PrimitiveType.Sphere, new Vector3(0, 1.3f, 5.42f), Vector3.one * 1.35f, glow);
        var glass = Lit(new Color(0.055f, 0.49f, 0.75f, 0.32f), "Glass");
        glassPanel = Primitive(PrimitiveType.Cube, new Vector3(2.3f, 0.97f, 1.7f), new Vector3(0.12f, 1.9f, 2.3f), glass);

        var body = Primitive(PrimitiveType.Capsule, Vector3.zero, Vector3.one, metal);
        var mesh = Object.Instantiate(body.GetComponent<MeshFilter>().sharedMesh);
        body.SetActive(false);
        Object.DestroyImmediate(body);
        actor = new GameObject("Skinned diagnostic character").transform;
        var root = new GameObject("Root bone").transform;
        root.SetParent(actor, false);
        joint = new GameObject("Upper body bone").transform;
        joint.SetParent(root, false);
        joint.localPosition = Vector3.up * 0.15f;
        mesh.bindposes = new[] { root.worldToLocalMatrix, joint.worldToLocalMatrix };
        var vertices = mesh.vertices;
        var weights = new BoneWeight[vertices.Length];
        for (int i = 0; i < weights.Length; i++)
        {
            float blend = Mathf.InverseLerp(-0.45f, 0.65f, vertices[i].y);
            weights[i] = new BoneWeight { boneIndex0 = 0, boneIndex1 = 1, weight0 = 1 - blend, weight1 = blend };
        }
        mesh.boneWeights = weights;
        skin = actor.gameObject.AddComponent<SkinnedMeshRenderer>();
        skin.sharedMesh = mesh;
        skin.rootBone = root;
        skin.bones = new[] { root, joint };
        skin.sharedMaterial = Lit(new Color(0.85f, 0.38f, 0.11f));
        skin.localBounds = new Bounds(Vector3.zero, Vector3.one * 4);
        var visor = Primitive(PrimitiveType.Sphere, Vector3.zero, Vector3.one, glass).transform;
        glassVisor = visor.gameObject;
        visor.SetParent(joint, false);
        visor.localPosition = new Vector3(0, 0.42f, -0.39f);
        visor.localScale = new Vector3(0.77f, 0.4f, 0.38f);

        var markers = Primitive(PrimitiveType.Cube, Vector3.zero, Vector3.one, metal);
        instanceMesh = markers.GetComponent<MeshFilter>().sharedMesh;
        markers.SetActive(false);
        Object.DestroyImmediate(markers);
        instanceMaterial = metal;
        instanceMaterial.enableInstancing = true;
        instances = new Matrix4x4[96];
        for (int i = 0; i < instances.Length; i++)
        {
            float angle = i / (float)instances.Length * Mathf.PI * 2;
            var p = new Vector3(Mathf.Sin(angle) * 6, 0.085f, 3 + Mathf.Cos(angle) * 6);
            instances[i] = Matrix4x4.TRS(p, Quaternion.Euler(0, angle * Mathf.Rad2Deg, 0),
                new Vector3(0.1f, 0.17f, (i % 4 == 0 ? 0.36f : 0.19f)));
        }

        particles = new GameObject("Ion particles").AddComponent<ParticleSystem>();
        particles.Stop(true, ParticleSystemStopBehavior.StopEmittingAndClear);
        var emission = particles.emission;
        emission.enabled = false;
        var main = particles.main;
        main.startLifetime = 4;
        main.startSize = 0.07f;
        main.simulationSpace = ParticleSystemSimulationSpace.World;
        particles.GetComponent<ParticleSystemRenderer>().sharedMaterial = glow;
        particles.useAutoRandomSeed = false;
        particles.randomSeed = 8205;
        particles.Play();
        var ion = new ParticleSystem.Particle[48];
        for (int i = 0; i < ion.Length; i++)
        {
            float angle = i * 2.39996f;
            ion[i] = new ParticleSystem.Particle { position = new Vector3(Mathf.Sin(angle) * (0.8f + i % 4 * 0.1f),
                0.5f + i * 0.045f, 4.8f + Mathf.Cos(angle) * 0.85f), startSize = 0.045f + (i % 5) * 0.011f,
                remainingLifetime = 3600, startLifetime = 3600, startColor = Color.white, randomSeed = (uint)i + 1 };
        }
        particles.SetParticles(ion, ion.Length);
        AddInterface(interactive);
        loadMs = (float)load.Elapsed.TotalMilliseconds;
    }

    static Material Lit(Color color, string kind = "")
    {
        var material = new Material(Resources.Load<Material>("URMDiagnosticLit" + kind));
        material.SetColor("_BaseColor", color);
        return material;
    }

    public static Texture2D CreateNormalMap() => CreateTexture(true);

    static Texture2D CreateTexture(bool normal)
    {
        var texture = new Texture2D(64, 64, TextureFormat.RGBA32, true, normal) { wrapMode = TextureWrapMode.Repeat };
        var colors = new Color[4096];
        for (var y = 0; y < 64; y++)
            for (var x = 0; x < 64; x++)
            {
                float fx = Mathf.Sin(x * Mathf.PI / 8);
                float fy = Mathf.Sin(y * Mathf.PI / 8);
                float tone = ((x / 8 + y / 8) % 2 == 0) ? 0.74f : 0.37f;
                colors[y * 64 + x] = normal ? new Color(0.5f + 0.19f * fx, 0.5f + 0.19f * fy, 0.92f, 1)
                    : new Color(tone, tone, tone, 1);
            }
        texture.SetPixels(colors);
        texture.Apply(true, !normal);
        return texture;
    }

    static GameObject Primitive(PrimitiveType type, Vector3 position, Vector3 scale, Material material)
    {
        var obj = GameObject.CreatePrimitive(type);
        obj.transform.position = position;
        obj.transform.localScale = scale;
        obj.GetComponent<Renderer>().sharedMaterial = material;
        return obj;
    }

    void AddInterface(bool interactive)
    {
        var canvas = new GameObject("Diagnostic HUD").AddComponent<Canvas>();
        canvas.renderMode = interactive ? RenderMode.ScreenSpaceOverlay : RenderMode.ScreenSpaceCamera;
        canvas.worldCamera = camera;
        canvas.planeDistance = 0.35f;
        var label = new GameObject("Status").AddComponent<Text>();
        label.transform.SetParent(canvas.transform, false);
        label.font = Resources.GetBuiltinResource<Font>("LegacyRuntime.ttf");
        label.text = interactive ? "CONTROLES MOBILE" : "URM   |   DIAGNÓSTICO GRÁFICO";
        label.fontSize = 16;
        label.color = new Color(0.54f, 0.89f, 1, 1);
        label.rectTransform.anchorMin = new Vector2(0, 1);
        label.rectTransform.anchorMax = new Vector2(0, 1);
        label.rectTransform.pivot = new Vector2(0, 1);
        label.rectTransform.anchoredPosition = new Vector2(18, -13);
        label.rectTransform.sizeDelta = new Vector2(340, 30);
    }

    void Pose(float time, Vector3 position, float yaw, float pitch)
    {
        actor.position = position + Vector3.up * (1.06f + Mathf.Sin(time * 2) * 0.075f);
        joint.localRotation = Quaternion.Euler(4, Mathf.Sin(time * 2) * 25, Mathf.Cos(time * 2) * 13);
        floor.SetVector("_BlobPosition", blobShadow ? actor.position : Vector3.forward * 1000);
        var orbit = Quaternion.Euler(pitch, yaw, 0);
        camera.transform.position = position + orbit * new Vector3(0, 3.5f, -8.5f);
        camera.transform.LookAt(position + new Vector3(0, 1, 1.95f));
        if (SystemInfo.supportsInstancing)
            Graphics.DrawMeshInstanced(instanceMesh, 0, instanceMaterial, instances, instances.Length);
    }

    void CaptureSeries(string output)
    {
        Capture(output, "reactor", 0.75f, 0);
        Capture(output, "occlusion", 1.42f, -35);
        Capture(output, "motion", 2.7f, 26);
        var cameraData = camera.GetUniversalAdditionalCameraData();
        cameraData.renderPostProcessing = false;
        Capture(output, "reactor_no_post", 0.75f, 0);
        cameraData.renderPostProcessing = true;
        var particleRenderer = particles.GetComponent<ParticleSystemRenderer>();
        particleRenderer.enabled = false;
        Capture(output, "reactor_no_particles", 0.75f, 0);
        particleRenderer.enabled = true;
        glassPanel.SetActive(false);
        glassVisor.SetActive(false);
        Capture(output, "reactor_no_transparency", 0.75f, 0);
        glassPanel.SetActive(true);
        glassVisor.SetActive(true);
        skin.enabled = false;
        glassVisor.SetActive(false);
        Capture(output, "reactor_no_character", 0.75f, 0);
        skin.enabled = true;
        glassVisor.SetActive(true);
        blobShadow = false;
        Capture(output, "reactor_no_blob", 0.75f, 0);
        blobShadow = true;
        keyLight.intensity *= 0.25f;
        fillLight.intensity *= 0.25f;
        Capture(output, "reactor_low_light", 0.75f, 0);
        keyLight.intensity *= 4;
        fillLight.intensity *= 4;
    }

    void Capture(string output, string name, float time, float yaw)
    {
        Pose(time, Vector3.zero, yaw, 0);
        var target = RenderTexture.GetTemporary(Width, Height, 24, RenderTextureFormat.ARGB32,
            RenderTextureReadWrite.sRGB);
        var previous = RenderTexture.active;
        camera.targetTexture = target;
        Canvas.ForceUpdateCanvases();
        camera.Render();
        RenderTexture.active = target;
        var screenshot = new Texture2D(Width, Height, TextureFormat.RGBA32, false);
        screenshot.ReadPixels(new Rect(0, 0, Width, Height), 0, 0);
        screenshot.Apply();
        File.WriteAllBytes(Path.Combine(output, name + ".png"), screenshot.EncodeToPNG());
        camera.targetTexture = null;
        RenderTexture.active = previous;
        RenderTexture.ReleaseTemporary(target);
        Object.DestroyImmediate(screenshot);
    }

    static string Output(string dir)
    {
        string output = Path.Combine(dir, "out-" + SystemInfo.graphicsDeviceType);
        Directory.CreateDirectory(output);
        return output;
    }

    public static void Windows(string dir)
    {
        var scene = new Diagnostics(false);
        string output = Output(dir);
        scene.CaptureSeries(output);
        File.WriteAllText(Path.Combine(output, "done.txt"), SystemInfo.graphicsDeviceType.ToString());
    }

    public static IEnumerator Android(string dir, bool interactive)
    {
        var scene = new Diagnostics(interactive);
        if (interactive)
        {
            var controls = new GameObject("Touch controls").AddComponent<MobileTouchControls>();
#if ENABLE_INPUT_SYSTEM
            using var input = new MobileInputActions(controls);
#endif
            var position = Vector3.zero;
            var rotation = Vector2.zero;
            while (true)
            {
#if ENABLE_INPUT_SYSTEM
                var actions = input.Read();
#else
                var actions = controls.State;
#endif
                var motion = Quaternion.Euler(0, rotation.x, 0) * new Vector3(actions.Move.x, 0, actions.Move.y);
                position += motion * (Time.unscaledDeltaTime * 2.6f);
                rotation += actions.Look;
                rotation.y = Mathf.Clamp(rotation.y, -28, 28);
                scene.Pose(Time.time, position, rotation.x, rotation.y);
                yield return null;
            }
        }
        string output = Output(dir);
        scene.CaptureSeries(output);
        QualitySettings.vSyncCount = 0;
        Application.targetFrameRate = 120;
        var frameTimes = new List<float>(3600);
        UnityEngine.Debug.Log($"URM_DIAGNOSTIC api={SystemInfo.graphicsDeviceType} gpu={SystemInfo.graphicsDeviceName}");
        const int warmup = 180;
        var clock = Stopwatch.StartNew();
        for (int frame = 0; frame < warmup || clock.Elapsed.TotalSeconds < 30; frame++)
        {
            if (frame == warmup)
                clock.Restart();
            float time = (float)clock.Elapsed.TotalSeconds;
            var position = new Vector3(Mathf.Sin(time * 0.55f), 0, Mathf.Sin(time * 0.24f));
            scene.keyLight.intensity = 1.2f + Mathf.Sin(time * 0.3f) * 0.45f;
            scene.Pose(time, position, Mathf.Sin(time * 0.45f) * 19, 0);
            yield return null;
            if (frame >= warmup)
                frameTimes.Add(Time.unscaledDeltaTime * 1000);
        }
        File.WriteAllLines(Path.Combine(output, "timings.txt"), frameTimes.ConvertAll(
            x => x.ToString("R", System.Globalization.CultureInfo.InvariantCulture)));
        File.WriteAllText(Path.Combine(output, "stats.txt"),
            FormattableString.Invariant($"{scene.loadMs:R} {Profiler.GetTotalAllocatedMemoryLong()} {Profiler.GetAllocatedMemoryForGraphicsDriver()} {SystemInfo.supportsInstancing} {Screen.width} {Screen.height}"));
        File.WriteAllText(Path.Combine(output, "done.txt"), SystemInfo.graphicsDeviceType.ToString());
    }

}
