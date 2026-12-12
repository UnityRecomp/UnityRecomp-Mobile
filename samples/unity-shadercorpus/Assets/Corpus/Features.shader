// Feature-matrix reference shader for the graphics recompilation pipeline (UnityRecomp-Mobile).
// Built by the Unity 2022.3.62f2 editor for D3D11 and for Android GLES3/Vulkan, so that the
// serialized parameter blocks, program records and variant tables can be compared.
Shader "URM/Corpus/Features"
{
    Properties
    {
        _MainTex ("Main", 2D) = "white" {}
        _SecondTex ("Second", 2D) = "black" {}
        _ThirdTex ("Third", 2D) = "gray" {}
        _Cube ("Cube", Cube) = "" {}
        _Vol ("Volume", 3D) = "" {}
        _Arr ("Array", 2DArray) = "" {}
        _Color ("Color", Color) = (1,1,1,1)
        _Scalar ("Scalar", Float) = 1
        _Count ("Count", Int) = 2
    }
    SubShader
    {
        Tags { "RenderType"="Opaque" "Queue"="Geometry" }
        Pass
        {
            Name "FEATURES"
            Cull Back ZWrite On ZTest LEqual
            CGPROGRAM
            #pragma target 3.5
            #pragma vertex vert
            #pragma fragment frag
            #pragma multi_compile _ KW_A KW_B
            #pragma multi_compile_fragment _ FRAG_ON
            #pragma multi_compile_vertex _ VERT_ON
            #pragma multi_compile_instancing
            #include "UnityCG.cginc"

            sampler2D _MainTex;
            float4 _MainTex_ST;
            Texture2D _SecondTex;
            SamplerState sampler_SecondTex;
            Texture2D _ThirdTex;
            SamplerState my_point_clamp_sampler;
            samplerCUBE _Cube;
            sampler3D _Vol;
            UNITY_DECLARE_TEX2DARRAY(_Arr);
            UNITY_DECLARE_SHADOWMAP(_Shadow);

            float _Scalar;
            int _Count;
            uint _Mask;
            float2 _Two;
            float3 _Three;
            float4 _Vecs[4];
            float4x4 _Mtx;
            float3x3 _Mtx3;

            CBUFFER_START(UnityPerMaterial)
                half4 _Color;
                float _MatScalar;
                float4 _MatArray[3];
            CBUFFER_END

            UNITY_INSTANCING_BUFFER_START(Props)
                UNITY_DEFINE_INSTANCED_PROP(float4, _InstColor)
            UNITY_INSTANCING_BUFFER_END(Props)

            struct appdata
            {
                float4 vertex : POSITION;
                float3 normal : NORMAL;
                float4 tangent : TANGENT;
                float4 color : COLOR;
                float2 uv0 : TEXCOORD0;
                float2 uv1 : TEXCOORD1;
                float4 uv2 : TEXCOORD2;
                float3 uv3 : TEXCOORD3;
                UNITY_VERTEX_INPUT_INSTANCE_ID
            };
            struct v2f
            {
                float4 pos : SV_POSITION;
                float2 uv : TEXCOORD0;
                float3 normal : TEXCOORD1;
                float4 color : COLOR0;
                float extra : TEXCOORD2;
                nointerpolation int index : TEXCOORD3;
                float3 world : TEXCOORD4;
                UNITY_VERTEX_INPUT_INSTANCE_ID
            };

            v2f vert (appdata v)
            {
                v2f o;
                UNITY_SETUP_INSTANCE_ID(v);
                UNITY_TRANSFER_INSTANCE_ID(v, o);
                float4 p = v.vertex;
            #ifdef VERT_ON
                p.xyz += v.normal * _Scalar + v.uv3 * _Three;
            #endif
                o.pos = UnityObjectToClipPos(p);
                o.uv = TRANSFORM_TEX(v.uv0, _MainTex) + v.uv1 * _Two;
                o.normal = mul(_Mtx3, UnityObjectToWorldNormal(v.normal)) + v.tangent.xyz * v.tangent.w;
                o.color = v.color * v.uv2;
                o.extra = dot(mul(_Mtx, p), _Vecs[min(_Count, 3)]);
                o.index = (int)(_Mask & 3u);
                o.world = mul(unity_ObjectToWorld, p).xyz;
                return o;
            }

            fixed4 frag (v2f i) : SV_Target
            {
                UNITY_SETUP_INSTANCE_ID(i);
                float4 c = tex2D(_MainTex, i.uv) * _Color;
            #if defined(KW_A)
                c += _SecondTex.Sample(sampler_SecondTex, i.uv) * _MatScalar;
            #elif defined(KW_B)
                c += _ThirdTex.Sample(my_point_clamp_sampler, i.uv) + texCUBE(_Cube, i.normal);
            #endif
            #ifdef FRAG_ON
                c += tex3D(_Vol, i.world) + UNITY_SAMPLE_TEX2DARRAY(_Arr, float3(i.uv, i.index));
                c *= UNITY_SAMPLE_SHADOW(_Shadow, float3(i.uv, i.extra));
            #endif
                c += _MatArray[i.index] * i.color + UNITY_ACCESS_INSTANCED_PROP(Props, _InstColor);
                return c;
            }
            ENDCG
        }
        Pass
        {
            Name "BLENDED"
            Tags { "LightMode"="Always" }
            Blend SrcAlpha OneMinusSrcAlpha
            ZWrite Off
            Cull Off
            Stencil { Ref 2 Comp Always Pass Replace }
            CGPROGRAM
            #pragma vertex vert
            #pragma fragment frag
            #include "UnityCG.cginc"
            fixed4 _Color;
            float _Fade;
            float4 vert (float4 v : POSITION) : SV_POSITION { return UnityObjectToClipPos(v); }
            fixed4 frag () : SV_Target { return fixed4(_Color.rgb, _Color.a * _Fade); }
            ENDCG
        }
    }
}
