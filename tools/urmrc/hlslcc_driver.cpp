// Host driver for Unity-Technologies/HLSLcc (deps/src/HLSLcc): translates DXBC containers that carry a
// reconstructed RDEF chunk to GLSL ES / Vulkan GLSL and records every reflection callback as JSON.
//
//   urm_hlslcc <es300|es310|vulkan> <flags-hex> <out-prefix> <stage0.dxbc> [<stage1.dxbc> ...]
//
// All stages of one invocation share a GLSLCrossDependencyData, so varying locations and Vulkan bindings
// agree between the vertex and fragment programs of a variant. Output: <out-prefix>.<i>.glsl and
// <out-prefix>.<i>.json. The exit status is non-zero when any stage fails; nothing is written for it.
#include "hlslcc.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string esc(const std::string& s)
{
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c == '\n') o += "\\n";
        else if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o;
}

struct Recorder : HLSLccReflection {
    std::ostringstream out;
    bool first = true;
    bool failed = false;
    void rec(const std::string& body)
    {
        out << (first ? "\n  " : ",\n  ") << "{" << body << "}";
        first = false;
    }
    void OnDiagnostics(const std::string& error, int line, bool isError) override
    {
        if (isError) failed = true;
        rec("\"k\":\"diag\",\"error\":" + std::to_string(isError) + ",\"line\":" + std::to_string(line) +
            ",\"text\":\"" + esc(error) + "\"");
    }
    void OnInputBinding(const std::string& name, int bindIndex) override
    {
        rec("\"k\":\"input\",\"name\":\"" + esc(name) + "\",\"bind\":" + std::to_string(bindIndex));
    }
    bool OnConstantBuffer(const std::string& name, size_t size, size_t members) override
    {
        rec("\"k\":\"cb\",\"name\":\"" + esc(name) + "\",\"size\":" + std::to_string(size) + ",\"members\":" +
            std::to_string(members));
        return true;
    }
    bool OnConstant(const std::string& name, int bindIndex, SHADER_VARIABLE_TYPE type, int rows, int cols,
                    bool isMatrix, int arraySize, bool isUsed) override
    {
        rec("\"k\":\"const\",\"name\":\"" + esc(name) + "\",\"bind\":" + std::to_string(bindIndex) + ",\"type\":" +
            std::to_string(type) + ",\"rows\":" + std::to_string(rows) + ",\"cols\":" + std::to_string(cols) +
            ",\"matrix\":" + std::to_string(isMatrix) + ",\"array\":" + std::to_string(arraySize) + ",\"used\":" +
            std::to_string(isUsed));
        return true;
    }
    void OnConstantBufferBinding(const std::string& name, int bindIndex) override
    {
        rec("\"k\":\"cbbind\",\"name\":\"" + esc(name) + "\",\"bind\":" + std::to_string(bindIndex));
    }
    void OnTextureBinding(const std::string& name, int bindIndex, int samplerIndex, bool ms, HLSLCC_TEX_DIMENSION dim,
                          bool isUAV) override
    {
        rec("\"k\":\"tex\",\"name\":\"" + esc(name) + "\",\"bind\":" + std::to_string(bindIndex) + ",\"sampler\":" +
            std::to_string(samplerIndex) + ",\"ms\":" + std::to_string(ms) + ",\"dim\":" + std::to_string(dim) +
            ",\"uav\":" + std::to_string(isUAV));
    }
    void OnBufferBinding(const std::string& name, int bindIndex, bool isUAV) override
    {
        rec("\"k\":\"buf\",\"name\":\"" + esc(name) + "\",\"bind\":" + std::to_string(bindIndex) + ",\"uav\":" +
            std::to_string(isUAV));
    }
    void OnStorageImage(int bindIndex, unsigned int access) override
    {
        rec("\"k\":\"image\",\"bind\":" + std::to_string(bindIndex) + ",\"access\":" + std::to_string(access));
    }
    void OnFragmentOutputDeclaration(int components, int index) override
    {
        rec("\"k\":\"fragout\",\"components\":" + std::to_string(components) + ",\"index\":" + std::to_string(index));
    }
};

std::string signatures(const std::vector<ShaderInfo::InOutSignature>& list)
{
    std::ostringstream o;
    o << "[";
    for (size_t i = 0; i < list.size(); ++i) {
        const auto& s = list[i];
        o << (i ? "," : "") << "{\"semantic\":\"" << esc(s.semanticName) << "\",\"index\":" << s.ui32SemanticIndex
          << ",\"register\":" << s.ui32Register << ",\"mask\":" << s.ui32Mask << ",\"type\":" << s.eComponentType
          << ",\"system\":" << s.eSystemValueType << ",\"rwmask\":" << (unsigned)s.ui32ReadWriteMask << "}";
    }
    return o.str() + "]";
}

}  // namespace

int main(int argc, char** argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: urm_hlslcc <es300|es310|vulkan> <flags-hex> <out-prefix> <stage.dxbc>...\n");
        return 2;
    }
    std::string lang_name = argv[1];
    GLLang lang = lang_name == "es300" ? LANG_ES_300 : lang_name == "es310" ? LANG_ES_310 : LANG_440;
    unsigned flags = (unsigned)strtoul(argv[2], nullptr, 16);
    std::string prefix = argv[3];
    // GLSL ES output must not request desktop ARB extensions (Unity's GLES3 programs have none).
    GlExtensions ext = {};
    if (lang == LANG_440) {
        ext.ARB_explicit_attrib_location = 1;
        ext.ARB_explicit_uniform_location = 1;
        ext.ARB_shading_language_420pack = 1;
    }
    GLSLCrossDependencyData deps;
    int status = 0;
    for (int i = 4; i < argc; ++i) {
        std::ifstream f(argv[i], std::ios::binary);
        std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (data.size() < 32 || data.compare(0, 4, "DXBC") != 0) {
            fprintf(stderr, "%s: not a DXBC container\n", argv[i]);
            return 3;
        }
        HLSLccSamplerPrecisionInfo precisions;
        Recorder rec;
        GLSLShader result;
        int ok = TranslateHLSLFromMem(data.data(), flags, lang, &ext, &deps, precisions, rec, &result);
        if (!ok || rec.failed) {
            fprintf(stderr, "%s: HLSLcc translation failed%s\n", argv[i], rec.out.str().c_str());
            status = 1;
            continue;
        }
        std::string base = prefix + "." + std::to_string(i - 4);
        std::ofstream(base + ".glsl", std::ios::binary) << result.sourceCode;
        std::ofstream(base + ".json", std::ios::binary)
            << "{\"type\":" << result.shaderType << ",\"inputs\":" << signatures(result.reflection.psInputSignatures)
            << ",\"outputs\":" << signatures(result.reflection.psOutputSignatures) << ",\"calls\":[" << rec.out.str()
            << "\n]}\n";
    }
    return status;
}
