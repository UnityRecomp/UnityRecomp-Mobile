Shader "URM/Diagnostic Floor"
{
    Properties
    {
        _Lightmap ("HDR lightmap", 2D) = "white" {}
    }
    SubShader
    {
        Tags { "RenderPipeline"="UniversalPipeline" "RenderType"="Opaque" }
        Pass
        {
            HLSLPROGRAM
            #pragma vertex Vert
            #pragma fragment Frag
            #include "Packages/com.unity.render-pipelines.universal/ShaderLibrary/Core.hlsl"
            TEXTURE2D(_Lightmap);
            SAMPLER(sampler_Lightmap);
            float4 _BlobPosition;
            struct Attributes { float4 position : POSITION; float2 uv : TEXCOORD0; };
            struct Varyings { float4 position : SV_POSITION; float3 world : TEXCOORD0; float2 uv : TEXCOORD1; };
            Varyings Vert(Attributes input)
            {
                Varyings result;
                result.world = TransformObjectToWorld(input.position.xyz);
                result.position = TransformWorldToHClip(result.world);
                result.uv = input.uv;
                return result;
            }
            half4 Frag(Varyings input) : SV_Target
            {
                float2 grid = abs(frac(input.world.xz * 0.5 - 0.5) - 0.5);
                float tile = smoothstep(0.012, 0.027, min(grid.x, grid.y));
                float shadow = smoothstep(0.36, 1.15, distance(input.world.xz, _BlobPosition.xz));
                float3 baked = SAMPLE_TEXTURE2D(_Lightmap, sampler_Lightmap, input.uv).rgb;
                return half4(baked * lerp(0.09, 0.26, tile) * lerp(0.42, 1, shadow), 1);
            }
            ENDHLSL
        }
    }
}
