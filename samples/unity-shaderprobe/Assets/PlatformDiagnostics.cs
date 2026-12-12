using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using UnityEngine;
using UnityEngine.AI;
using UnityEngine.Networking;

public sealed class PlatformDiagnostics : MonoBehaviour
{
    void OnApplicationPause(bool paused) => Debug.Log($"URM_PLATFORM_PAUSE {paused}");
    void OnApplicationFocus(bool focused) => Debug.Log($"URM_PLATFORM_FOCUS {focused}");

    public IEnumerator Run(string directory)
    {
        string output = Path.Combine(directory, "out-" + SystemInfo.graphicsDeviceType);
        Directory.CreateDirectory(output);
        var results = new List<string>();
        void Record(string name, bool success)
        {
            var status = $"{name} {(success ? "PASS" : "FAIL")}";
            results.Add(status);
            Debug.Log("URM_PLATFORM " + status);
        }

        var cube = new GameObject("Platform box");
        var collider = cube.AddComponent<BoxCollider>();
        Physics.SyncTransforms();
        yield return new WaitForFixedUpdate();
        bool rayHit = Physics.Raycast(new Vector3(0, 2, 0), Vector3.down, out var hit, 4);
        var all = Physics.RaycastAll(new Vector3(0, 2, 0), Vector3.down, 4);
        var overlap = Physics.OverlapBox(Vector3.zero, Vector3.one * 0.25f);
        Debug.Log($"URM_PLATFORM_RAYCAST hit={rayHit} collider={(hit.collider ? hit.collider.name : "null")} " +
                  $"distance={hit.distance:R} all={all.Length} overlap={overlap.Length} " +
                  $"scene={Physics.defaultPhysicsScene.IsValid()} mode={Physics.simulationMode} " +
                  $"collider_type={(collider != null ? "present" : "MISSING (engine class stripped?)")} " +
                  $"bounds={(collider != null ? collider.bounds.ToString() : "-")}");
        File.WriteAllText(Path.Combine(output, "physics_raycast.txt"),
            $"{rayHit} {(hit.collider ? hit.collider.name : "null")} {hit.distance:R} {all.Length} {overlap.Length} " +
            $"{Physics.defaultPhysicsScene.IsValid()} {Physics.simulationMode} {(collider != null ? "present" : "missing")}");
        Record("physics_raycast", collider != null && rayHit && hit.collider == collider && Mathf.Abs(hit.distance - 1.5f) < 0.001f);

        var source = new NavMeshBuildSource
        {
            shape = NavMeshBuildSourceShape.Box,
            transform = Matrix4x4.identity,
            size = new Vector3(12, 0.2f, 12),
        };
        var data = NavMeshBuilder.BuildNavMeshData(NavMesh.GetSettingsByIndex(0),
            new List<NavMeshBuildSource> { source }, new Bounds(Vector3.zero, new Vector3(14, 4, 14)),
            Vector3.zero, Quaternion.identity);
        bool navigable = false;
        if (data != null)
        {
            NavMeshDataInstance registration = NavMesh.AddNavMeshData(data);
            var path = new NavMeshPath();
            navigable = NavMesh.CalculatePath(Vector3.left, Vector3.right, NavMesh.AllAreas, path)
                && path.status == NavMeshPathStatus.PathComplete;
            registration.Remove();
            Destroy(data);
        }
        Record("navigation_build_and_path", navigable);

        var clip = new AnimationClip { legacy = true };
        clip.SetCurve("", typeof(Transform), "localPosition.x", AnimationCurve.Linear(0, 0, 1, 4));
        clip.SampleAnimation(cube, 0.5f);
        Record("animation_clip_sample", Mathf.Abs(cube.transform.localPosition.x - 2) < 0.001f);
        Destroy(cube);
        Destroy(clip);

        const string key = "URMPlatformDiagnostics-v11";
        const string text = "URM-Platform-v11";
        PlayerPrefs.SetString(key, text);
        PlayerPrefs.Save();
        Record("playerprefs", PlayerPrefs.HasKey(key) && PlayerPrefs.GetString(key) == text);
        PlayerPrefs.DeleteKey(key);
        PlayerPrefs.Save();

        string pathName = Path.Combine(output, "platform-fixture.txt");
        File.WriteAllText(pathName, text);
        Record("persistent_files", File.ReadAllText(pathName) == text);
        using (var request = UnityWebRequest.Get(new Uri(pathName).AbsoluteUri))
        {
            yield return request.SendWebRequest();
            Record("unitywebrequest_file", request.result == UnityWebRequest.Result.Success &&
                   request.downloadHandler.text == text);
        }
        File.Delete(pathName);
        File.WriteAllText(Path.Combine(output, "graphics_capabilities.txt"),
            $"{SystemInfo.graphicsDeviceType} {SystemInfo.supportsGeometryShaders} {SystemInfo.supportedRandomWriteTargetCount}");
        File.WriteAllLines(Path.Combine(output, "platform_results.txt"), results);
        File.WriteAllText(Path.Combine(output, "done.txt"), SystemInfo.graphicsDeviceType.ToString());
    }
}
