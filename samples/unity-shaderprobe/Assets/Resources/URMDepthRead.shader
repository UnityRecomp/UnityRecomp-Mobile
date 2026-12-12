// Copies a sampleable depth buffer (RenderTextureFormat.Depth) into a float colour target so the probe can
// read the raw depth values the GPU stored (no linearisation, no platform remapping). Used through
// CommandBuffer.Blit, which binds the source as _MainTex and handles the render-texture orientation.
Shader "URM/DepthRead"
{
    Properties { _MainTex ("Depth", 2D) = "black" {} }
    SubShader
    {
        Pass
        {
            ZTest Always ZWrite Off Cull Off
            CGPROGRAM
            #pragma vertex vert_img
            #pragma fragment frag
            #include "UnityCG.cginc"
            sampler2D_float _MainTex;   // full precision: plain sampler2D is low precision on mobile
            float4 frag(v2f_img i) : SV_Target { return float4(tex2D(_MainTex, i.uv).r, 0, 0, 1); }
            ENDCG
        }
    }
}
