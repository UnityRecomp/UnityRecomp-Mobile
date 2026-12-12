using System;
using System.Linq;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using UnityEngine;
using UnityEngine.Rendering;
using UnityEngine.Experimental.Rendering;

// Generic shader render probe (UnityRecomp-Mobile graphics validation).
//
// The same player code runs on Windows (D3D11, the game's original shaders) and on Android (OpenGL ES 3 and
// Vulkan, the reconstructed shaders). It reads <cases dir>/cases.json, loads each case's AssetBundle, draws
// the requested pass into a 128x128 linear ARGB32 target with deterministic inputs and writes the pixels to
// <cases dir>/out-<api>/<id>.rgba (+ .png). Comparison happens on the host (tools/urmrc/shader_probe.py).
// A case that fails is reported with its reason; nothing is substituted.
public sealed class ProbeRenderer
{
    const int Size = 128;

    [Serializable] public sealed class FloatProp { public string name; public float value; }
    [Serializable] public sealed class VectorProp { public string name; public float x, y, z, w; }
    // Material texture slot filled with a game texture (a bundle made from the "texcontainer" bundle).
    // One Transform of a game skeleton (V13 character probe), parent = index into the same list (-1: root).
    [Serializable] public sealed class Node { public string name; public int parent = -1; public float px, py, pz, rx, ry, rz, rw = 1, sx = 1, sy = 1, sz = 1; }
    [Serializable] public sealed class TextureProp { public string name; public string bundle; public float sx = 1, sy = 1, ox, oy; }
    [Serializable]
    public sealed class Case
    {
        public string id;
        public string bundle;
        public int pass;
        public string pass_name = "";
        public string[] keywords = new string[0];
        public FloatProp[] floats = new FloatProp[0];
        public VectorProp[] vectors = new VectorProp[0];
        public string mesh = "quad";
        public string mode = "color";   // "depth": perspective camera, tilted quad (depth varies per pixel)
        public string lighting = "";
        public int stimulus;
        public string ramp = "";
        public string rampBundle = "";
        public TextureProp[] textures = new TextureProp[0];
        public string meshBundle = "";   // game mesh (a bundle made from the "meshcontainer" bundle)
        public int submesh;
        public bool flip;                // game mesh seen from the other side (one-sided meshes, culling)
        public Node[] skeleton = new Node[0];   // game hierarchy under the Animation component's GameObject
        public int[] bones = new int[0];        // SkinnedMeshRenderer.m_Bones as skeleton indices
        public int rootBone = -1;
        public int rendererNode = -1;           // skeleton node holding the SkinnedMeshRenderer
        public string clipBundle = "";          // legacy AnimationClip (a bundle made from "clipcontainer")
        public float clipTime;
        // Colour mode: camera distance along -z. The orthographic view keeps clip = object space (as identity
        // does) but gives shaders a real _WorldSpaceCameraPos (the crewmate shader dithers itself away below
        // _FadeEnd camera distance).
        public float cameraDistance;
        public bool rampOnly;
        public bool fixedTime;
        public float time;
    }
    [Serializable] public sealed class CaseList { public Case[] cases = new Case[0]; }

    Texture2D tex2D;
    Cubemap texCube;
    Texture3D tex3D;
    Texture2DArray tex2DArray;
    Texture2D shadowMask;
    Texture2D lightmapHdr;
    Mesh upwardQuad;
    Mesh quad;
    Mesh characterMesh;
    Texture2D clampRamp;
    Texture2D transparentBlack;
    readonly Dictionary<string, Texture2D> probeTextures = new Dictionary<string, Texture2D>();

    // Renders every case of <dir>/cases.json. Used by the Android player and, for the D3D11 reference, by the
    // Windows editor in batch mode (BuildShaderProbe.WindowsRender): same code, same inputs.
    public static void RunCases(string dir)
    {
        var probe = new ProbeRenderer();
        string api = SystemInfo.graphicsDeviceType.ToString();
        string output = Path.Combine(dir, "out-" + api);
        Directory.CreateDirectory(output);
        Debug.Log($"URM_PROBE_BEGIN api={api} version={SystemInfo.graphicsDeviceVersion} " +
                  $"gpu={SystemInfo.graphicsDeviceName} dir={dir}");
        CaseList list;
        try
        {
            list = JsonUtility.FromJson<CaseList>(File.ReadAllText(Path.Combine(dir, "cases.json")));
        }
        catch (Exception e)
        {
            Debug.Log("URM_PROBE_FATAL " + e.Message);
            return;
        }
        probe.CreateInputs();
        // Every case bundle comes from the same container (same internal file name), so only one can be
        // loaded at a time: cases are grouped by bundle and the previous bundle is unloaded first.
        AssetBundle bundle = null;
        string loaded = null;
        foreach (var c in list.cases)
        {
            string status;
            try
            {
                if (loaded != c.bundle)
                {
                    if (bundle != null)
                        bundle.Unload(true);
                    bundle = null;
                    loaded = c.bundle;
                    bundle = AssetBundle.LoadFromFile(Path.Combine(dir, c.bundle));
                }
                if (bundle == null)
                    throw new Exception("bundle did not load");
                var shaders = bundle.LoadAllAssets<Shader>();
                if (shaders.Length != 1)
                    throw new Exception($"{shaders.Length} shaders in bundle");
                status = probe.Run(shaders[0], c, dir, output);
            }
            catch (Exception e)
            {
                status = "status=error reason=" + e.Message.Replace('\n', ' ');
            }
            Debug.Log($"URM_PROBE_CASE id={c.id} {status}");
        }
        if (bundle != null)
            bundle.Unload(true);
        foreach (var texture in probe.probeTextures.Values)
            UnityEngine.Object.DestroyImmediate(texture);
        foreach (var mesh in probe.probeMeshes.Values)
            UnityEngine.Object.DestroyImmediate(mesh);
        foreach (var clip in probe.probeClips.Values)
            UnityEngine.Object.DestroyImmediate(clip);
        Debug.Log("URM_PROBE_END");
        File.WriteAllText(Path.Combine(output, "done.txt"), api + "\n");
    }

    void CreateInputs()
    {
        var colors = new Color32[16];
        for (int i = 0; i < 16; i++)
            colors[i] = new Color32((byte)(40 + 13 * i), (byte)(230 - 11 * i), (byte)(i % 2 == 0 ? 200 : 60),
                                    (byte)(255 - 8 * i));
        tex2D = new Texture2D(4, 4, TextureFormat.RGBA32, false, true)
            { filterMode = FilterMode.Point, wrapMode = TextureWrapMode.Repeat };
        tex2D.SetPixels32(colors);
        tex2D.Apply();
        clampRamp = UnityEngine.Object.Instantiate(tex2D);
        clampRamp.wrapMode = TextureWrapMode.Clamp;
        transparentBlack = new Texture2D(1, 1, TextureFormat.RGBA32, false, true);
        transparentBlack.SetPixel(0, 0, Color.clear);
        transparentBlack.Apply(false, true);
        texCube = new Cubemap(4, TextureFormat.RGBA32, false) { filterMode = FilterMode.Point };
        for (int f = 0; f < 6; f++)
        {
            var face = new Color[16];
            for (int i = 0; i < 16; i++)
                face[i] = new Color(0.15f * f, colors[i].g / 255f, 1 - 0.1f * f, 1);
            texCube.SetPixels(face, (CubemapFace)f);
        }
        texCube.Apply();
        tex3D = new Texture3D(2, 2, 2, TextureFormat.RGBA32, false) { filterMode = FilterMode.Point };
        var voxels = new Color32[8];
        Array.Copy(colors, voxels, 8);
        tex3D.SetPixels32(voxels);
        tex3D.Apply();
        tex2DArray = new Texture2DArray(4, 4, 2, TextureFormat.RGBA32, false, true) { filterMode = FilterMode.Point };
        tex2DArray.SetPixels32(colors, 0);
        Array.Reverse(colors);
        tex2DArray.SetPixels32(colors, 1);
        tex2DArray.Apply();

        // Two-sided quad (each winding once) so the face-culling convention of the backend cannot hide it.
        var v = new[] { new Vector3(-1, -1, 0.25f), new Vector3(1, -1, 0.25f), new Vector3(1, 1, 0.25f), new Vector3(-1, 1, 0.25f) };
        quad = new Mesh
        {
            vertices = v,
            normals = new[] { Vector3.back, Vector3.back, Vector3.back, Vector3.back },
            tangents = new[] { new Vector4(1, 0, 0, 1), new Vector4(1, 0, 0, 1), new Vector4(1, 0, 0, 1), new Vector4(1, 0, 0, 1) },
            uv = new[] { Vector2.zero, Vector2.right, Vector2.one, Vector2.up },
            uv2 = new[] { new Vector2(0.1f, 0.2f), new Vector2(0.9f, 0.2f), new Vector2(0.9f, 0.8f), new Vector2(0.1f, 0.8f) },
            colors32 = new[] { new Color32(255, 255, 255, 255), new Color32(255, 128, 64, 255),
                               new Color32(64, 255, 128, 200), new Color32(128, 64, 255, 128) },
            triangles = new[] { 0, 2, 1, 0, 3, 2, 0, 1, 2, 0, 2, 3 },
        };
        upwardQuad = UnityEngine.Object.Instantiate(quad);
        upwardQuad.normals = Enumerable.Repeat(Vector3.up, 4).ToArray();
    }

    Material depthRead;

    MaterialPropertyBlock BindLighting(CommandBuffer draw, Case c, Material mat)
    {
        if (string.IsNullOrEmpty(c.lighting))
            return null;
        if (shadowMask == null)
        {
            shadowMask = new Texture2D(4, 4, TextureFormat.RGBA32, false, true)
                { filterMode = FilterMode.Point, wrapMode = TextureWrapMode.Clamp };
            lightmapHdr = new Texture2D(4, 4, TextureFormat.RGBAHalf, false, true)
                { filterMode = FilterMode.Point, wrapMode = TextureWrapMode.Clamp };
        }
        var mask = new Color[16];
        var hdr = new Color[16];
        for (int i = 0; i < mask.Length; i++)
        {
            float visibility = c.stimulus == 0 ? 1f : 0.15f;
            mask[i] = new Color(visibility, visibility, visibility, 1);
            float radiance = c.stimulus == 0 ? 0.15f : 1.75f;
            hdr[i] = new Color(radiance, radiance * 0.55f, radiance * 0.3f, 1);
        }
        shadowMask.SetPixels(mask);
        shadowMask.Apply();
        lightmapHdr.SetPixels(hdr);
        lightmapHdr.Apply();
        draw.SetGlobalVector("_WorldSpaceCameraPos", new Vector4(0, 0, -3, 1));
        draw.SetGlobalVector("_WorldSpaceLightPos0", new Vector4(0, 0, -1, 0));
        draw.SetGlobalVector("_LightColor0", new Vector4(0.8f, 0.7f, 0.6f, 1));
        var direction = c.lighting == "character" && c.stimulus == 1
            ? new Vector4(0.98f, 0, -0.2f, 0) : new Vector4(0, 0, -1, 0);
        draw.SetGlobalVector("_MainLightPosition", direction);
        draw.SetGlobalVector("_MainLightColor", new Vector4(0.8f, 0.64f, 0.52f, 1));
        draw.SetGlobalVector("_MainLightOcclusionProbes", new Vector4(1, 0, 0, 0));
        draw.SetGlobalVector("unity_ProbesOcclusion", Vector4.one);
        draw.SetGlobalVector("unity_LightmapST", new Vector4(1, 1, 0, 0));
        draw.SetGlobalVector("unity_Lightmap_HDR", new Vector4(1, 1, 0, 0));
        draw.SetGlobalTexture("_ShadowMapTexture", shadowMask);
        draw.SetGlobalTexture("unity_ShadowMask", c.lighting == "mixing" ? shadowMask : Texture2D.whiteTexture);
        var properties = new MaterialPropertyBlock();
        properties.SetVector("unity_LightmapST", new Vector4(1, 1, 0, 0));
        properties.SetTexture("unity_Lightmap", lightmapHdr);
        properties.SetTexture("unity_ShadowMask", shadowMask);
        draw.SetGlobalTexture("unity_Lightmap", lightmapHdr);
        if (c.lighting == "blob" || c.lighting == "environment")
        {
            mat.SetColor("_Tint", Color.white);
            mat.SetColor("_EmissionTint", Color.clear);
        }
        if (c.lighting == "blob")
        {
            var blobCenters = new Vector4[20];
            if (c.stimulus != 0)
                blobCenters[0] = new Vector4(0, 0, 0.25f, 0);
            draw.SetGlobalVectorArray("_GlobalShadow", blobCenters);
            draw.SetGlobalVector("_PlayerPos", Vector4.zero);
            mat.SetFloat("_ShadowRadius", 0.4f);
            mat.SetFloat("_ShadowFalloff", 0.2f);
            mat.SetFloat("_ShadowOpacity", 0.85f);
        }
        return properties;
    }

    // Raw depth values (one float per pixel, bottom row first, as ReadPixels returns colour).
    void ReadDepth(RenderTexture depth, string path)
    {
        if (depthRead == null)
            depthRead = new Material(Resources.Load<Shader>("URMDepthRead"));
        var values = RenderTexture.GetTemporary(Size, Size, 0, RenderTextureFormat.RFloat, RenderTextureReadWrite.Linear);
        using (var cb = new CommandBuffer())
        {
            cb.Blit(depth, values, depthRead);
            Graphics.ExecuteCommandBuffer(cb);
        }
        var image = new Texture2D(Size, Size, TextureFormat.RFloat, false, true);
        var previous = RenderTexture.active;
        RenderTexture.active = values;
        image.ReadPixels(new Rect(0, 0, Size, Size), 0, 0);
        image.Apply();
        RenderTexture.active = previous;
        File.WriteAllBytes(path, image.GetRawTextureData());
        UnityEngine.Object.DestroyImmediate(image);
        RenderTexture.ReleaseTemporary(values);
    }

    readonly Dictionary<string, Mesh> probeMeshes = new Dictionary<string, Mesh>();
    readonly Dictionary<string, AnimationClip> probeClips = new Dictionary<string, AnimationClip>();

    AnimationClip LoadProbeClip(string dir, string file)
    {
        if (probeClips.TryGetValue(file, out var clip))
            return clip;
        var bundle = AssetBundle.LoadFromFile(Path.Combine(dir, file));
        if (bundle == null)
            throw new IOException("could not load probe clip " + file);
        try
        {
            clip = bundle.LoadAllAssets<AnimationClip>().Single();
            probeClips.Add(file, clip);
            return clip;
        }
        finally
        {
            bundle.Unload(false);
        }
    }

    readonly Dictionary<string, Bounds> poseBounds = new Dictionary<string, Bounds>();

    Mesh Pose(string dir, Case c, Mesh shared, float time)
    {
        var nodes = new Transform[c.skeleton.Length];
        for (int i = 0; i < nodes.Length; i++)
        {
            var n = c.skeleton[i];
            nodes[i] = new GameObject(n.name).transform;
            if (n.parent >= 0)
                nodes[i].SetParent(nodes[n.parent], false);
            nodes[i].localPosition = new Vector3(n.px, n.py, n.pz);
            nodes[i].localRotation = new Quaternion(n.rx, n.ry, n.rz, n.rw);
            nodes[i].localScale = new Vector3(n.sx, n.sy, n.sz);
        }
        var root = nodes[0].gameObject;
        try
        {
            if (!string.IsNullOrEmpty(c.clipBundle))
            {
                var clip = LoadProbeClip(dir, c.clipBundle);
                if (!clip.legacy)
                    throw new Exception("clip " + clip.name + " is not legacy");
                clip.SampleAnimation(root, time);
            }
            var holder = nodes[c.rendererNode].gameObject;
            var skinned = holder.AddComponent<SkinnedMeshRenderer>();
            skinned.sharedMesh = shared;
            skinned.bones = c.bones.Select(b => nodes[b]).ToArray();
            if (c.rootBone >= 0)
                skinned.rootBone = nodes[c.rootBone];
            // Bake in the renderer's local space, then undo its own transform relative to the root: the probe
            // frames the result like the bind-pose mesh.
            var baked = new Mesh();
            skinned.BakeMesh(baked, true);
            return baked;
        }
        finally
        {
            UnityEngine.Object.DestroyImmediate(root);
        }
    }

    Mesh LoadProbeMesh(string dir, string file)
    {
        if (probeMeshes.TryGetValue(file, out var mesh))
            return mesh;
        var bundle = AssetBundle.LoadFromFile(Path.Combine(dir, file));
        if (bundle == null)
            throw new IOException("could not load probe mesh " + file);
        try
        {
            mesh = bundle.LoadAllAssets<Mesh>().Single();
            probeMeshes.Add(file, mesh);
            return mesh;
        }
        finally
        {
            bundle.Unload(false);
        }
    }

    // Maps a game mesh into the probe view: its thinnest bounds axis faces the camera, the largest extent of
    // the other two fills 80% of the frame; colour mode keeps clip-space depth around 0.25 as for the quad.
    static Matrix4x4 FitMesh(Bounds b, bool perspective)
    {
        var e = b.extents;
        Quaternion face = Quaternion.identity;
        if (e.y <= e.x && e.y <= e.z) face = Quaternion.Euler(-90, 0, 0);
        else if (e.x <= e.y && e.x <= e.z) face = Quaternion.Euler(0, 90, 0);
        var r = face * e;
        float span = Mathf.Max(Mathf.Abs(r.x), Mathf.Abs(r.y), 1e-6f);
        float depth = Mathf.Max(Mathf.Abs(r.z), 1e-6f);
        var center = Matrix4x4.Translate(-b.center);
        if (perspective)
            return Matrix4x4.TRS(Vector3.zero, Quaternion.Euler(35, 0, 15), Vector3.one * (1.1f / span)) *
                   Matrix4x4.Rotate(face) * center;
        return Matrix4x4.TRS(new Vector3(0, 0, 0.25f), Quaternion.identity,
                             new Vector3(0.8f / span, 0.8f / span, 0.2f / depth)) * Matrix4x4.Rotate(face) * center;
    }

    Texture2D LoadProbeTexture(string dir, string file)
    {
        if (probeTextures.TryGetValue(file, out var texture))
            return texture;
        var bundle = AssetBundle.LoadFromFile(Path.Combine(dir, file));
        if (bundle == null)
            throw new IOException("could not load probe texture " + file);
        try
        {
            texture = bundle.LoadAllAssets<Texture2D>().Single();
            probeTextures.Add(file, texture);
            return texture;
        }
        finally
        {
            bundle.Unload(false);
        }
    }

    Mesh CharacterMesh()
    {
        if (characterMesh != null)
            return characterMesh;
        var capsule = GameObject.CreatePrimitive(PrimitiveType.Capsule);
        characterMesh = UnityEngine.Object.Instantiate(capsule.GetComponent<MeshFilter>().sharedMesh);
        UnityEngine.Object.DestroyImmediate(capsule);
        // Character_V2 decodes the palette ID from R/G and uses B as the specular mask.
        characterMesh.colors32 = Enumerable.Repeat(new Color32(0, 0, 230, 255), characterMesh.vertexCount).ToArray();
        return characterMesh;
    }

    string Run(Shader shader, Case c, string dir, string output)
    {
        if (!shader.isSupported)
            return "status=unsupported shader=" + shader.name;
        var mat = new Material(shader);
        // Passes are addressed by name: the player picks the first supported SubShader, which on a backend
        // may be a later one with other passes (e.g. a URP target-2.0 SubShader on GLES3).
        int pass = c.pass;
        if (!string.IsNullOrEmpty(c.pass_name))
        {
            pass = mat.FindPass(c.pass_name);
            if (pass < 0)
            {
                var count = mat.passCount;
                UnityEngine.Object.DestroyImmediate(mat);
                return $"status=absent reason=pass '{c.pass_name}' not in the active subshader ({count} passes)";
            }
        }
        if (pass >= mat.passCount)
            return $"status=error reason=pass {pass} of {mat.passCount}";
        for (int i = 0; i < shader.GetPropertyCount(); i++)
        {
            if (shader.GetPropertyType(i) != ShaderPropertyType.Texture)
                continue;
            var id = shader.GetPropertyNameId(i);
            switch (shader.GetPropertyTextureDimension(i))
            {
                case TextureDimension.Tex2D: mat.SetTexture(id, tex2D); break;
                case TextureDimension.Cube: mat.SetTexture(id, texCube); break;
                case TextureDimension.Tex3D: mat.SetTexture(id, tex3D); break;
                case TextureDimension.Tex2DArray: mat.SetTexture(id, tex2DArray); break;
            }
        }
        // The editor enables the property drawers' default keywords on new materials (e.g. a KeywordEnum's
        // first value); the case's keyword set must be the material's whole set, as in the game's materials.
        mat.shaderKeywords = new string[0];
        foreach (var k in c.keywords)
            mat.EnableKeyword(k);
        foreach (var f in c.floats)
            mat.SetFloat(f.name, f.value);
        foreach (var p in c.vectors)
            mat.SetVector(p.name, new Vector4(p.x, p.y, p.z, p.w));
        if (c.ramp == "clamp")
            mat.SetTexture("_Ramp", clampRamp);
        if (!string.IsNullOrEmpty(c.rampBundle))
            mat.SetTexture("_Ramp", LoadProbeTexture(dir, c.rampBundle));
        foreach (var t in c.textures)
        {
            mat.SetTexture(t.name, LoadProbeTexture(dir, t.bundle));
            mat.SetTextureScale(t.name, new Vector2(t.sx, t.sy));
            mat.SetTextureOffset(t.name, new Vector2(t.ox, t.oy));
        }
        if (c.rampOnly)
        {
            mat.SetTexture("_MainTex", transparentBlack);
            mat.SetFloat("_SpecularCutoff", 2f);
            mat.SetFloat("_InnerThickness", 0f);
        }

        // Colour and a sampleable 32-bit depth buffer: passes with ColorMask 0 (DepthOnly, ShadowCaster) are
        // validated through the depth values they store, read back as floats (<id>.depth).
        var target = RenderTexture.GetTemporary(Size, Size, 0, RenderTextureFormat.ARGB32, RenderTextureReadWrite.Linear);
        var depth = RenderTexture.GetTemporary(Size, Size, 32, RenderTextureFormat.Depth);
        bool perspective = c.mode == "depth";
        using (var draw = new CommandBuffer())
        {
            draw.SetRenderTarget(target.colorBuffer, depth.depthBuffer);
            draw.ClearRenderTarget(true, true, new Color(0.025f, 0.04f, 0.08f, 1));
            if (perspective)
            {
                // Camera at z = -3 looking down +z; Unity converts the projection to the backend's clip space
                // (reversed Z on D3D11/Vulkan, [-1, 1] on GLES).
                var view = Matrix4x4.Scale(new Vector3(1, 1, -1)) *
                           Matrix4x4.TRS(new Vector3(0, 0, -3), Quaternion.identity, Vector3.one).inverse;
                draw.SetViewProjectionMatrices(view, Matrix4x4.Perspective(50, 1, 0.5f, 10));
            }
            else if (c.cameraDistance > 0)
            {
                // view z = -(z + d); Ortho(n = d - 1, f = d + 1) maps it back to z: same clip space as identity.
                float d = c.cameraDistance;
                var view = Matrix4x4.Scale(new Vector3(1, 1, -1)) *
                           Matrix4x4.TRS(new Vector3(0, 0, -d), Quaternion.identity, Vector3.one).inverse;
                draw.SetViewProjectionMatrices(view, Matrix4x4.Ortho(-1, 1, -1, 1, d - 1, d + 1));
                draw.SetGlobalVector("_WorldSpaceCameraPos", new Vector4(0, 0, -d, 1));
            }
            else
            {
                draw.SetViewProjectionMatrices(Matrix4x4.identity, Matrix4x4.identity);
            }
            // URP ShadowCaster inputs (directional and punctual paths) and a depth/normal bias.
            draw.SetGlobalVector("_LightDirection", new Vector4(0.3f, 0.5f, -0.81f, 0));
            draw.SetGlobalVector("_LightPosition", new Vector4(0.5f, 1.5f, -2, 1));
            draw.SetGlobalVector("_ShadowBias", new Vector4(-0.01f, -0.02f, 0, 0));
            var properties = BindLighting(draw, c, mat);
            // Deterministic time-dependent built-ins.
            float time = c.fixedTime ? c.time : 1f;
            draw.SetGlobalVector("_Time", new Vector4(time / 20, time, time * 2, time * 3));
            draw.SetGlobalVector("_SinTime", new Vector4(0.12f, 0.25f, 0.5f, 0.84f));
            draw.SetGlobalVector("_CosTime", new Vector4(0.99f, 0.97f, 0.88f, 0.54f));
            if (c.fixedTime)
            {
                // URP Shader Graph reads a different built-in from legacy Unity shaders.
                draw.SetGlobalVector("_TimeParameters", new Vector4(time, Mathf.Sin(time), Mathf.Cos(time), 0));
                draw.SetGlobalVector("_SinTime", new Vector4(Mathf.Sin(time / 8), Mathf.Sin(time / 4), Mathf.Sin(time / 2), Mathf.Sin(time)));
                draw.SetGlobalVector("_CosTime", new Vector4(Mathf.Cos(time / 8), Mathf.Cos(time / 4), Mathf.Cos(time / 2), Mathf.Cos(time)));
            }
            draw.SetGlobalVector("unity_DeltaTime", new Vector4(0.016f, 60, 0.016f, 60));
            var model = perspective
                ? Matrix4x4.TRS(Vector3.zero, Quaternion.Euler(55, 0, 20), new Vector3(1.3f, 1.3f, 1))
                : Matrix4x4.Scale(new Vector3(0.73f, 0.66f, 1));
            var mesh = c.mesh == "character" ? CharacterMesh() : c.lighting == "blob" ? upwardQuad : quad;
            int submesh = 0;
            Mesh baked = null;
            if (!string.IsNullOrEmpty(c.meshBundle))
            {
                mesh = LoadProbeMesh(dir, c.meshBundle);
                submesh = Mathf.Clamp(c.submesh, 0, mesh.subMeshCount - 1);
                model = FitMesh(mesh.bounds, perspective);
                if (c.skeleton.Length > 0)
                {
                    // Skinned with the game's bones, posed by the game's clip (CPU skinning: BakeMesh), framed by
                    // the bind-pose bounds so the motion stays visible between clip times.
                    // Frame with the bounds of the pose at clip time 0 (same for every time of the clip).
                    string frameKey = c.meshBundle + "|" + c.clipBundle;
                    if (!poseBounds.TryGetValue(frameKey, out var bounds))
                    {
                        var reference = Pose(dir, c, mesh, 0f);
                        bounds = reference.bounds;
                        UnityEngine.Object.DestroyImmediate(reference);
                        poseBounds.Add(frameKey, bounds);
                    }
                    model = FitMesh(bounds, perspective);
                    baked = Pose(dir, c, mesh, c.clipTime);
                    mesh = baked;
                }
                if (c.flip)
                    model = Matrix4x4.Translate(new Vector3(0, 0, perspective ? 0 : 0.25f)) * Matrix4x4.Rotate(Quaternion.Euler(0, 180, 0)) *
                            Matrix4x4.Translate(new Vector3(0, 0, perspective ? 0 : -0.25f)) * model;
            }
            draw.DrawMesh(mesh, model, mat, submesh, pass, properties);
            Graphics.ExecuteCommandBuffer(draw);
            if (baked != null)
                UnityEngine.Object.DestroyImmediate(baked);
        }
        ReadDepth(depth, Path.Combine(output, c.id + ".depth"));
        RenderTexture.ReleaseTemporary(depth);
        var image = new Texture2D(Size, Size, TextureFormat.RGBA32, false, true);
        var previous = RenderTexture.active;
        RenderTexture.active = target;
        image.ReadPixels(new Rect(0, 0, Size, Size), 0, 0);
        image.Apply();
        RenderTexture.active = previous;
        RenderTexture.ReleaseTemporary(target);
        var raw = image.GetRawTextureData();
        File.WriteAllBytes(Path.Combine(output, c.id + ".rgba"), raw);
        File.WriteAllBytes(Path.Combine(output, c.id + ".png"), image.EncodeToPNG());
        var distinct = new HashSet<Color32>(image.GetPixels32()).Count;
        UnityEngine.Object.DestroyImmediate(image);
        var enabledList = string.Join(",", mat.enabledKeywords.Select(k => k.name));
        UnityEngine.Object.DestroyImmediate(mat);
        return $"status=rendered colors={distinct} shader={shader.name} passes={shader.passCount} pass={pass} " +
               $"enabled={enabledList}";
    }
}

// Texture format benchmark (tools/urmrc/texture_bench.py): <dir>/bench.json lists bundles made from the
// "texcontainer" bundle with the game's lightmap in one format each (RGBAHalf, ASTC HDR). For each one it logs
// runtime memory, load+upload time and the GPU time of a fixed full-screen sampling draw, and writes mip
// `lod` of the texture as read by the GPU (<dir>/out-<api>/<id>.half, RGBA half floats) for a quality check.
public static class TextureBench
{
    [Serializable] public sealed class Item { public string id; public string bundle; }
    [Serializable]
    public sealed class Bench
    {
        public Item[] items = new Item[0];
        public int size = 1024, taps = 8, iterations = 30, rounds = 3, lod = 3, lod_size = 512;
    }

    static void Sync(RenderTexture rt)
    {
        AsyncGPUReadback.Request(rt, 0, 0, 1, 0, 1, 0, 1).WaitForCompletion();
    }

    static void Draw(Material mat, RenderTexture rt, int count)
    {
        using (var cb = new CommandBuffer())
        {
            cb.SetRenderTarget(rt);
            for (int i = 0; i < count; i++)
                cb.DrawProcedural(Matrix4x4.identity, mat, 0, MeshTopology.Triangles, 3);
            Graphics.ExecuteCommandBuffer(cb);
        }
    }

    public static void Run(string dir)
    {
        string api = SystemInfo.graphicsDeviceType.ToString();
        string output = Path.Combine(dir, "out-" + api);
        Directory.CreateDirectory(output);
        var bench = JsonUtility.FromJson<Bench>(File.ReadAllText(Path.Combine(dir, "bench.json")));
        var shader = Resources.Load<Shader>("URMTexBench");
        Debug.Log($"URM_BENCH_BEGIN api={api} gpu={SystemInfo.graphicsDeviceName} " +
                  $"astc_hdr={SystemInfo.IsFormatSupported(GraphicsFormat.RGBA_ASTC4X4_UFloat, FormatUsage.Sample)} " +
                  $"shader={(shader != null && shader.isSupported)}");
        foreach (var item in bench.items)
        {
            string line;
            AssetBundle bundle = null;
            Material mat = null;
            RenderTexture rt = null, lodRt = null;
            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                bundle = AssetBundle.LoadFromFile(Path.Combine(dir, item.bundle));
                if (bundle == null) throw new Exception("bundle did not load");
                var textures = bundle.LoadAllAssets<Texture2D>();
                if (textures.Length != 1) throw new Exception($"{textures.Length} textures in bundle");
                var tex = textures[0];
                mat = new Material(shader);
                mat.SetTexture("_MainTex", tex);
                mat.SetFloat("_Taps", bench.taps);
                mat.SetFloat("_Lod", -1);
                rt = new RenderTexture(bench.size, bench.size, 0, RenderTextureFormat.ARGBHalf, RenderTextureReadWrite.Linear);
                rt.Create();
                Draw(mat, rt, 1);
                Sync(rt);
                double loadMs = sw.Elapsed.TotalMilliseconds;
                long memory = UnityEngine.Profiling.Profiler.GetRuntimeMemorySizeLong(tex);
                double best = double.MaxValue;
                for (int r = 0; r < bench.rounds; r++)
                {
                    sw.Restart();
                    Draw(mat, rt, bench.iterations);
                    Sync(rt);
                    best = Math.Min(best, sw.Elapsed.TotalMilliseconds / bench.iterations);
                }
                mat.SetFloat("_Lod", bench.lod);
                lodRt = new RenderTexture(bench.lod_size, bench.lod_size, 0, RenderTextureFormat.ARGBHalf, RenderTextureReadWrite.Linear);
                lodRt.Create();
                Draw(mat, lodRt, 1);
                var read = AsyncGPUReadback.Request(lodRt);
                read.WaitForCompletion();
                if (read.hasError) throw new Exception("readback failed");
                File.WriteAllBytes(Path.Combine(output, item.id + ".half"), read.GetData<byte>().ToArray());
                line = $"status=ok format={tex.graphicsFormat} size={tex.width}x{tex.height} mips={tex.mipmapCount} " +
                       $"memory={memory} load_ms={loadMs:F2} draw_ms={best:F3} taps={bench.taps} target={bench.size}";
            }
            catch (Exception e)
            {
                line = "status=error reason=" + e.Message.Replace('\n', ' ');
            }
            finally
            {
                if (rt != null) rt.Release();
                if (lodRt != null) lodRt.Release();
                if (mat != null) UnityEngine.Object.DestroyImmediate(mat);
                if (bundle != null) bundle.Unload(true);
            }
            Debug.Log($"URM_BENCH id={item.id} {line}");
        }
        File.WriteAllText(Path.Combine(output, "bench_done.txt"), api + "\n");
        Debug.Log("URM_BENCH_END");
    }
}

// Numeric probe (tools/urmrc/shader_numeric.py, V12): draws each pass of URM/Numeric into a 256x256 RGBAFloat
// target and writes the raw floats to <dir>/out-<api>/pass<n>.f32 (see URMNumeric.shader for the layout).
public static class NumericProbe
{
    public const int Size = 256;

    public static void Run(string dir)
    {
        string api = SystemInfo.graphicsDeviceType.ToString();
        string output = Path.Combine(dir, "out-" + api);
        Directory.CreateDirectory(output);
        var shader = Resources.Load<Shader>("URMNumeric");
        Debug.Log($"URM_NUMERIC_BEGIN api={api} gpu={SystemInfo.graphicsDeviceName} driver={SystemInfo.graphicsDeviceVersion} " +
                  $"shader={(shader != null && shader.isSupported)}");
        var mat = new Material(shader);
        var rt = new RenderTexture(Size, Size, 0, RenderTextureFormat.ARGBFloat, RenderTextureReadWrite.Linear);
        rt.Create();
        for (int pass = 0; pass < mat.passCount; pass++)
        {
            using (var cb = new CommandBuffer())
            {
                cb.SetRenderTarget(rt);
                cb.ClearRenderTarget(false, true, new Color(-1, -1, -1, -1));
                cb.DrawProcedural(Matrix4x4.identity, mat, pass, MeshTopology.Triangles, 3);
                Graphics.ExecuteCommandBuffer(cb);
            }
            var read = AsyncGPUReadback.Request(rt);
            read.WaitForCompletion();
            string line;
            if (read.hasError)
                line = "status=error reason=readback";
            else
            {
                File.WriteAllBytes(Path.Combine(output, $"pass{pass}.f32"), read.GetData<byte>().ToArray());
                line = "status=ok";
            }
            Debug.Log($"URM_NUMERIC pass={pass} {line}");
        }
        rt.Release();
        UnityEngine.Object.DestroyImmediate(mat);
        File.WriteAllText(Path.Combine(output, "numeric_done.txt"), api + "\n");
        Debug.Log("URM_NUMERIC_END");
    }
}

public sealed class ShaderProbe : MonoBehaviour
{
    [RuntimeInitializeOnLoadMethod]
    static void Boot()
    {
        new GameObject("Shader probe").AddComponent<ShaderProbe>();
    }

    static string CasesDir()
    {
        var args = Environment.GetCommandLineArgs();
        for (int i = 0; i + 1 < args.Length; i++)
            if (args[i] == "-urm-cases")
                return args[i + 1];
        return Application.persistentDataPath;
    }

    IEnumerator Start()
    {
        yield return null;
        var dir = CasesDir();
        if (File.Exists(Path.Combine(dir, "platform.txt")))
            yield return gameObject.AddComponent<PlatformDiagnostics>().Run(dir);
        else if (File.Exists(Path.Combine(dir, InputMappingProbe.AssetFile)))
            yield return InputMappingProbe.Run(dir);
        else if (File.Exists(Path.Combine(dir, "touch.txt")))
            yield return Diagnostics.Android(dir, true);
        else if (File.Exists(Path.Combine(dir, "diagnostic.txt")))
            yield return Diagnostics.Android(dir, false);
        else if (File.Exists(Path.Combine(dir, "bench.json")))
            TextureBench.Run(dir);
        else if (File.Exists(Path.Combine(dir, "numeric.txt")))
            NumericProbe.Run(dir);
        else
            ProbeRenderer.RunCases(dir);
        yield return null;
        Application.Quit(0);
    }
}
