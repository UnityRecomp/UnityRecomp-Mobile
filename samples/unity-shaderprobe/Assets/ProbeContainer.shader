// Container only: shader_probe.py replaces this Shader object's type tree in the built AssetBundles with
// the shader under test (the game's original D3D11 shader on Windows, the reconstruction on Android).
Shader "URM/ProbeContainer"
{
    SubShader
    {
        Pass
        {
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            #include "UnityCG.cginc"
            float4 vert(float4 v : POSITION) : SV_POSITION { return UnityObjectToClipPos(v); }
            fixed4 frag() : SV_Target { return fixed4(1, 0, 1, 1); }
            ENDCG
        }
    }
}
