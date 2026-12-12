using System.Runtime.InteropServices;
using UnityEngine;

public sealed class ProbeScene : MonoBehaviour
{
    RenderTexture target;
    string status;

#if UNITY_ANDROID && !UNITY_EDITOR
    [DllImport("urmprobe")]
    static extern int urm_probe_validate();
#endif

    void Start()
    {
        Application.targetFrameRate = 30;
        target = new RenderTexture(960, 540, 24);
        Camera.main.targetTexture = target;
#if UNITY_ANDROID && !UNITY_EDITOR
        int result = urm_probe_validate();
        status = result >= 0 ? $"ARM64: {result} vetores coincidem" : $"ARM64: falha no vetor {-1 - result}";
        if (result < 0) Debug.LogError(status);
        else Debug.Log(status);
#endif
        Debug.Log($"URM Unity 3D scene | {Application.unityVersion} | {SystemInfo.graphicsDeviceName}");
    }

    void Update() => transform.Rotate(22f * Time.deltaTime, 36f * Time.deltaTime, 0f, Space.World);

    void OnGUI()
    {
        if (target != null)
            GUI.DrawTexture(new Rect(0, 0, Screen.width, Screen.height), target, ScaleMode.ScaleToFit);
        if (!string.IsNullOrEmpty(status))
            GUI.Label(new Rect(16, 16, Screen.width - 32, 36), status);
    }

    void OnDestroy()
    {
        if (target != null)
            target.Release();
    }
}
