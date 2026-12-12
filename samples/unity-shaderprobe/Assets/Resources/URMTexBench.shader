// Texture sampling benchmark for the HDR lightmap formats (UnityRecomp-Mobile, tools/urmrc/texture_bench.py).
// Full-screen triangle; every pixel takes _Taps bilinear samples of _MainTex spread over the texture so the
// cost is dominated by texture fetch bandwidth (format dependent). _Lod selects a mip for the quality readback.
Shader "URM/TexBench"
{
    Properties
    {
        _MainTex ("Texture", 2D) = "black" {}
        _Taps ("Taps", Float) = 8
        _Lod ("Lod", Float) = -1
    }
    SubShader
    {
        Pass
        {
            ZTest Always ZWrite Off Cull Off
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            #include "UnityCG.cginc"

            sampler2D _MainTex;
            float _Taps;
            float _Lod;

            struct v2f { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };

            v2f vert(uint id : SV_VertexID)
            {
                v2f o;
                float2 p = float2((id << 1) & 2, id & 2);
                o.pos = float4(p * 2 - 1, 0, 1);
                o.uv = p;
                return o;
            }

            float4 frag(v2f i) : SV_Target
            {
                if (_Lod >= 0)
                    return tex2Dlod(_MainTex, float4(i.uv, 0, _Lod));
                float4 sum = 0;
                for (int t = 0; t < (int)_Taps; t++)
                {
                    float2 o = frac(i.uv * (1.0 + t * 0.37) + t * float2(0.1618, 0.2718));
                    sum += tex2D(_MainTex, o);
                }
                return sum / _Taps;
            }
            ENDCG
        }
    }
}
