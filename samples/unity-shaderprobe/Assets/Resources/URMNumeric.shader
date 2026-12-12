// Numeric probe of the GPU operations behind the ShaderGraph hash noise (UnityRecomp-Mobile V12,
// tools/urmrc/shader_numeric.py). Full-screen triangle into a 256x256 RGBAFloat target: pixel (i, j) is
// case idx = i + 256 j, written into the output so the readback does not depend on the API's row order.
//   pass 0 "dot":     x = dot(cell, (12.9898, 78.233))  -> (idx, x, sin x, frac(sin x * 43758.5453))   as in the game
//   pass 1 "exact":   x = idx * 45/128 (exact in fp32)   -> (idx, x, sin x, frac(sin x * 43758.5453))   sin only
//   pass 2 "reduced": the same x as pass 1, sin after a two-constant reduction to [-pi, pi]
//   pass 3 "dotred":  the pass 0 x with the reduced sin
Shader "URM/Numeric"
{
    SubShader
    {
        CGINCLUDE
        #include "UnityCG.cginc"
        struct v2f { float4 pos : SV_POSITION; };
        v2f vert(uint id : SV_VertexID)
        {
            v2f o;
            float2 p = float2((id << 1) & 2, id & 2);
            o.pos = float4(p * 2 - 1, 0, 1);
            return o;
        }
        float caseIndex(float4 pos) { return floor(pos.x) + 256.0 * floor(pos.y); }
        float2 cell(float idx) { return float2(fmod(idx, 256.0), floor(idx / 256.0)); }
        float reducedSin(float x)
        {
            // 2*pi = 6.28125 + 0.0019353071795864769: k * 6.28125 is exact for |k| < 2^15.
            float k = round(x * 0.15915494309189535);
            float r = x - k * 6.28125;
            r = r - k * 0.0019353071795864769;
            return sin(r);
        }
        float4 result(float idx, float x, float s) { return float4(idx, x, s, frac(s * 43758.5453)); }
        ENDCG
        ZTest Always ZWrite Off Cull Off
        Pass
        {
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            float4 frag(v2f i) : SV_Target
            {
                float idx = caseIndex(i.pos);
                float x = dot(cell(idx), float2(12.9898, 78.233));
                return result(idx, x, sin(x));
            }
            ENDCG
        }
        Pass
        {
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            float4 frag(v2f i) : SV_Target
            {
                float idx = caseIndex(i.pos);
                float x = idx * 0.3515625;
                return result(idx, x, sin(x));
            }
            ENDCG
        }
        Pass
        {
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            float4 frag(v2f i) : SV_Target
            {
                float idx = caseIndex(i.pos);
                float x = idx * 0.3515625;
                return result(idx, x, reducedSin(x));
            }
            ENDCG
        }
        Pass
        {
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            float4 frag(v2f i) : SV_Target
            {
                float idx = caseIndex(i.pos);
                float x = dot(cell(idx), float2(12.9898, 78.233));
                return result(idx, x, reducedSin(x));
            }
            ENDCG
        }
    }
}
