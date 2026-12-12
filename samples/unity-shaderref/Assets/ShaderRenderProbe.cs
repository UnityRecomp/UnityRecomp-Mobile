using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using UnityEngine;
using UnityEngine.Networking;
using UnityEngine.Rendering;

public sealed class ShaderRenderProbe : MonoBehaviour
{
    const int Size = 128;
    Texture2D preview;

    [RuntimeInitializeOnLoadMethod]
    static void StartProbe()
    {
        new GameObject("Shader render probe").AddComponent<ShaderRenderProbe>();
    }

    IEnumerator Start()
    {
        var images = new List<Color32[]>();
        Color32[] officialWhite = null;
        var variants = SystemInfo.graphicsDeviceType == GraphicsDeviceType.Vulkan
            ? new[] { "official", "rebuilt" }
            : new[] { "official", "rebuilt", "game", "fade", "ui" };
        foreach (var variant in variants)
        {
            using var request = UnityWebRequest.Get(Application.streamingAssetsPath + "/" + variant);
            yield return request.SendWebRequest();
            if (request.result != UnityWebRequest.Result.Success)
                throw new Exception(variant + ": " + request.error);
            var bundle = AssetBundle.LoadFromMemory(request.downloadHandler.data);
            if (bundle == null)
                throw new Exception("Could not load " + variant + " bundle");
            var shader = bundle.LoadAsset<Shader>("assets/refunlit.shader");
            if (shader == null || !shader.isSupported)
                throw new Exception(variant + ": shader unavailable");
            if (variant == "official")
                officialWhite = Render(shader, "official-white", Color.white);
            if (variant == "fade")
            {
                if (shader.name != "Airlock/UnlitFade")
                    throw new Exception("Unexpected Steam fade shader: " + shader.name);
                Color background = officialWhite[0];
                Color blended = Color.Lerp(background, Color.red, 0.5f);
                blended.a = 0.75f;
                Compare(FlatReference(officialWhite, blended),
                        Render(shader, "fade", Color.red, mat => mat.SetFloat("_Fade", 0.5f)),
                        "URM_FADE_SHADER_RESULT");
            }
            else if (variant == "ui")
            {
                if (shader.name != "Airlock/UI/OpaqueInFront")
                    throw new Exception("Unexpected Steam UI shader: " + shader.name);
                var ui = Render(shader, variant, Color.white);
                Compare(officialWhite, ui, "URM_UI_SHADER_RESULT");
                var filled = Render(shader, "ui-fill", Color.white, mat => {
                    mat.SetFloat("_Fill", 1);
                    mat.SetColor("_FillColor", Color.green);
                });
                Compare(FlatReference(officialWhite, Color.green), filled, "URM_UI_FILL_RESULT");
                Show(ui);
            }
            else if (variant == "game")
            {
                if (shader.name != "Unlit/Texture")
                    throw new Exception("Unexpected Steam sample shader: " + shader.name);
                Compare(officialWhite, Render(shader, variant, Color.white), "URM_GAME_SHADER_RESULT");
            }
            else
            {
                images.Add(Render(shader, variant, new Color(0.8f, 0.6f, 1, 1)));
                if (variant == "rebuilt")
                {
                    Compare(images[0], images[1], "URM_SHADER_RESULT");
                    Show(images[1]);
                }
            }
            bundle.Unload(true);
            yield return null;
        }
    }

    static Color32[] FlatReference(Color32[] original, Color32 inside)
    {
        var result = new Color32[original.Length];
        var background = original[0];
        for (int i = 0; i < result.Length; i++)
            result[i] = original[i].Equals(background) ? background : inside;
        return result;
    }

    void Show(Color32[] pixels)
    {
        if (preview == null)
            preview = new Texture2D(Size, Size, TextureFormat.RGBA32, false, true) { filterMode = FilterMode.Point };
        preview.SetPixels32(pixels);
        preview.Apply();
    }

    void OnGUI()
    {
        if (preview == null || Event.current.type != EventType.Repaint)
            return;
        float size = Mathf.Min(Screen.width, Screen.height) * 0.8f;
        GUI.DrawTexture(new Rect((Screen.width - size) / 2, (Screen.height - size) / 2, size, size), preview);
    }

    static void Compare(Color32[] reference, Color32[] result, string marker)
    {
        var distinct = new HashSet<Color32>(reference);
        int changed = 0, maxDifference = 0;
        for (int i = 0; i < reference.Length; i++)
        {
            Color32 a = reference[i], b = result[i];
            int delta = Mathf.Max(Mathf.Max(Mathf.Abs(a.r - b.r), Mathf.Abs(a.g - b.g)),
                                  Mathf.Max(Mathf.Abs(a.b - b.b), Mathf.Abs(a.a - b.a)));
            if (delta != 0)
                changed++;
            maxDifference = Mathf.Max(maxDifference, delta);
        }
        Debug.Log($"{marker} pixels={reference.Length} colors={distinct.Count} changed={changed} " +
                  $"max_delta={maxDifference} rgba_half={SystemInfo.SupportsTextureFormat(TextureFormat.RGBAHalf)} " +
                  $"astc4x4={SystemInfo.SupportsTextureFormat(TextureFormat.ASTC_4x4)} gpu={SystemInfo.graphicsDeviceVersion}");
    }

    static Color32[] Render(Shader shader, string variant, Color tint, Action<Material> configure = null)
    {
        var tex = new Texture2D(2, 2, TextureFormat.RGBA32, false, true) { filterMode = FilterMode.Point };
        tex.SetPixels32(new[] { new Color32(255, 40, 90, 255), new Color32(50, 255, 90, 255),
                                new Color32(50, 40, 255, 255), new Color32(255, 230, 60, 255) });
        tex.Apply();
        var mat = new Material(shader);
        if (mat.HasProperty("_MainTex"))
        {
            mat.mainTexture = tex;
            mat.mainTextureScale = new Vector2(2, 2);
            mat.mainTextureOffset = new Vector2(0.37f, 0.19f);
        }
        if (mat.HasProperty("_Color"))
            mat.color = tint;
        configure?.Invoke(mat);
        var mesh = new Mesh
        {
            vertices = new[] { new Vector3(-1, -1), new Vector3(1, -1), new Vector3(1, 1), new Vector3(-1, 1) },
            uv = new[] { Vector2.zero, Vector2.right, Vector2.one, Vector2.up },
            colors32 = new[] { (Color32)Color.white, (Color32)Color.white, (Color32)Color.white, (Color32)Color.white },
            triangles = new[] { 0, 2, 1, 0, 3, 2 },
        };
        using var draw = new CommandBuffer();
        var target = RenderTexture.GetTemporary(Size, Size, 24, RenderTextureFormat.ARGB32, RenderTextureReadWrite.Linear);
        draw.SetRenderTarget(target);
        draw.ClearRenderTarget(true, true, new Color(0.025f, 0.04f, 0.08f, 1));
        draw.SetViewProjectionMatrices(Matrix4x4.identity, Matrix4x4.identity);
        draw.DrawMesh(mesh, Matrix4x4.Scale(new Vector3(0.73f, 0.66f, 1)), mat, 0, 0);
        Graphics.ExecuteCommandBuffer(draw);
        var image = new Texture2D(Size, Size, TextureFormat.RGBA32, false, true);
        var previous = RenderTexture.active;
        RenderTexture.active = target;
        image.ReadPixels(new Rect(0, 0, Size, Size), 0, 0);
        image.Apply();
        RenderTexture.active = previous;
        using var unityPlayer = new AndroidJavaClass("com.unity3d.player.UnityPlayer");
        using var activity = unityPlayer.GetStatic<AndroidJavaObject>("currentActivity");
        using var cache = activity.Call<AndroidJavaObject>("getCacheDir");
        var path = Path.Combine(cache.Call<string>("getAbsolutePath"), variant + ".png");
        File.WriteAllBytes(path, image.EncodeToPNG());
        var pixels = image.GetPixels32();
        RenderTexture.ReleaseTemporary(target);
        Destroy(image);
        Destroy(mesh);
        Destroy(mat);
        Destroy(tex);
        return pixels;
    }
}
