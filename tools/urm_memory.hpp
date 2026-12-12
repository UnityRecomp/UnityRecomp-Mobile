#pragma once
#include "x64_state.hpp"
#include <algorithm>
#include <initializer_list>
#include <stdexcept>
#include <vector>

namespace urm {
// Guest addresses are integers, never host pointers. No executable mapping.
struct ImageMemory {
    struct Region { U rva, size; bool writable; };
    U preferred, base;
    std::vector<std::uint8_t> bytes;
    std::vector<Region> regions;
    ImageMemory(U preferred_, U base_, U size): preferred(preferred_), base(base_) {
        if (size == 0 || size > 128ULL*1024*1024 || base < 4096 || base > ~U{0}-size || preferred > ~U{0}-size)
            throw std::runtime_error("invalid image extent");
        bytes.resize(static_cast<std::size_t>(size));
    }
    void map(U rva, U size, bool writable, std::initializer_list<std::uint8_t> raw) {
        if (!size || rva > bytes.size() || size > bytes.size()-rva || raw.size()>size)
            throw std::runtime_error("invalid section extent");
        for (const auto& r: regions)
            if (rva < r.rva+r.size && r.rva < rva+size) throw std::runtime_error("overlapping sections");
        regions.push_back({rva,size,writable});
        std::copy(raw.begin(),raw.end(),bytes.begin()+static_cast<std::size_t>(rva));
    }
    U offset(U address, unsigned bits, bool writing=false) const {
        if (bits!=8 && bits!=16 && bits!=32 && bits!=64) throw std::runtime_error("invalid width");
        if (address<base) throw std::runtime_error("unmapped guest address");
        U rva=address-base, n=bits/8;
        for (const auto& r: regions) {
            if (rva>=r.rva && rva-r.rva<r.size && n<=r.size-(rva-r.rva)) {
                if (writing && !r.writable) throw std::runtime_error("write to read-only PE section");
                return rva;
            }
        }
        throw std::runtime_error("unmapped or cross-section guest access");
    }
    U read_raw(U rva,unsigned bits) const {
        U result=0;
        for (unsigned i=0;i<bits/8;++i) result |= U{bytes[rva+i]}<<(8*i);
        return result;
    }
    void write_raw(U rva,unsigned bits,U value) {
        for (unsigned i=0;i<bits/8;++i) bytes[rva+i]=static_cast<std::uint8_t>(value>>(8*i));
    }
    U load(U address,unsigned bits) const { return read_raw(offset(address,bits),bits); }
    void store(U address,unsigned bits,U value) { write_raw(offset(address,bits,true),bits,value); }
    U address(U rva) const {
        if (rva>=bytes.size()) throw std::runtime_error("RIP target outside image");
        return base+rva;
    }
    // Loader-only operation; does not grant write permission to translated code.
    void relocate_dir64(U rva) {
        U slot=offset(address(rva),64), old=read_raw(slot,64);
        if (old<preferred || old-preferred>=bytes.size()) throw std::runtime_error("DIR64 target outside image");
        write_raw(slot,64,base+(old-preferred));
    }
};
struct MemoryState: X64 {
    ImageMemory& image;
    MemoryState(ImageMemory& m,U a,U b,U c,U d): X64(a,b,c,d),image(m) {}
    U image_address(U rva) const { return image.address(rva); }
    U load(U address,unsigned bits) const {
        return address<stack.size()?load_stack(address,bits):image.load(address,bits);
    }
    void store(U address,unsigned bits,U value) {
        if(address<stack.size()) store_stack(address,bits,value); else image.store(address,bits,value);
    }
};
}
