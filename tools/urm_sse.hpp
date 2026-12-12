#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <limits>
#include <stdexcept>
namespace urm_sse {
using Byte=std::uint8_t;
using V=std::array<Byte,16>;
static_assert(sizeof(float)==4 && sizeof(double)==8 && std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559,"IEEE floats required");
struct State {
    std::array<V,6> x{};
    std::array<bool,6> defined{};
    const std::array<Byte,32>& input;
    V& output;
    State(const std::array<Byte,32>& i,V& o):input(i),output(o){}
    const V& reg(unsigned r) const { if(r>=x.size() || !defined[r]) throw std::runtime_error("undefined XMM"); return x[r]; }
    void put(unsigned r,const V& v) { if(r>=x.size()) throw std::runtime_error("invalid XMM"); x[r]=v; defined[r]=true; }
    static void check(unsigned offset,unsigned n,unsigned cap,bool aligned) {
        if ((n!=4 && n!=8 && n!=16) || offset>cap || n>cap-offset || (aligned && offset%16)) throw std::runtime_error("invalid vector memory access");
    }
    V load(unsigned offset,unsigned n,bool aligned=false) const {check(offset,n,32,aligned);V v{};std::memcpy(v.data(),input.data()+offset,n);return v;}
    void store(unsigned offset,unsigned n,unsigned r,bool aligned=false) {check(offset,n,16,aligned);const auto& v=reg(r);std::memcpy(output.data()+offset,v.data(),n);}
    void move(unsigned d,unsigned s,unsigned n) {if(n==16){put(d,reg(s));return;} V v=reg(d);std::memcpy(v.data(),reg(s).data(),n);put(d,v);}
    template<class F> void arithmetic(unsigned d,const V& rhs,char op) {
        V v=reg(d); F a,b,c;std::memcpy(&a,v.data(),sizeof(F));std::memcpy(&b,rhs.data(),sizeof(F));
        // The initial probe is scoped to finite normal inputs or signed zero and normal/zero results.
        auto supported=[](F f){return std::isnormal(f)||f==F(0);};
        if(!supported(a)||!supported(b))throw std::runtime_error("unsupported FP input");
        switch(op){case '+':c=a+b;break;case '-':c=a-b;break;case '*':c=a*b;break;case '/':if(b==F(0))throw std::runtime_error("zero divisor");c=a/b;break;default:throw std::runtime_error("unknown FP op");}
        if(!supported(c))throw std::runtime_error("unsupported FP result");
        // Reject underflow-to-zero, except mathematical zero from these operations.
        if(c==F(0) && ((op=='*'&&a!=F(0)&&b!=F(0))||(op=='/'&&a!=F(0))))throw std::runtime_error("FP underflow");
        std::memcpy(v.data(),&c,sizeof(F));put(d,v);
    }
};
}
