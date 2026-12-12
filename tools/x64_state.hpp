#pragma once
#include <array>
#include <cstdint>
#include <cstdlib>

namespace urm {
using U = std::uint64_t;
constexpr U mask(unsigned bits) { return bits == 64 ? ~U{0} : (U{1} << bits) - 1; }
constexpr U sign(unsigned bits) { return U{1} << (bits - 1); }

struct X64 {
    // RAX RCX RDX RBX RSP RBP RSI RDI R8 ... R15
    std::array<U, 16> registers{}, defined{};
    std::array<std::array<U, 2>, 16> xmm{};
    std::array<bool, 16> xmm_defined{};
    std::array<std::uint8_t, 4096> stack{};
    std::array<bool, 4096> stack_defined{};
    bool cf_valid{};
    bool cf{}, of{}, sf{}, zf{}, pf{}, flags_valid{};

    X64(U a, U b, U c, U d) {
        registers[1] = a;
        registers[2] = b;
        registers[8] = c;
        registers[9] = d;
        defined[1] = defined[2] = defined[4] = defined[8] = defined[9] = mask(64);
        registers[4] = 2048 + 8; // Win64 callee-entry alignment, with space for home slots.
    }
    U read(unsigned slot, unsigned width, unsigned shift = 0) const {
        if (((defined[slot] >> shift) & mask(width)) != mask(width))
            std::abort();
        return (registers[slot] >> shift) & mask(width);
    }
    void write(unsigned slot, unsigned width, unsigned shift, U value) {
        value &= mask(width);
        if (width >= 32) {
            registers[slot] = value;
            defined[slot] = mask(64);
        } else {
            registers[slot] = (registers[slot] & ~(mask(width) << shift)) | (value << shift);
            defined[slot] |= mask(width) << shift;
        }
    }
    U load_stack(U address, unsigned bits) const {
        const unsigned size = bits / 8;
        if (address > stack.size() - size)
            std::abort();
        U value = 0;
        for (unsigned i = 0; i < size; ++i) {
            if (!stack_defined[address + i])
                std::abort();
            value |= U{stack[address + i]} << (8 * i);
        }
        return value;
    }
    void store_stack(U address, unsigned bits, U value) {
        const unsigned size = bits / 8;
        if (address > stack.size() - size)
            std::abort();
        for (unsigned i = 0; i < size; ++i) {
            stack[address + i] = static_cast<std::uint8_t>(value >> (8 * i));
            stack_defined[address + i] = true;
        }
    }
    U xmm_lane(unsigned i, unsigned lane) const {
        if (!xmm_defined[i])
            std::abort();
        return xmm[i][lane];
    }
    void write_xmm(unsigned i, U low, U high) {
        xmm[i] = {low,high};
        xmm_defined[i] = true;
    }
    U common(U value, unsigned bits) {
        value &= mask(bits);
        sf = bool(value & sign(bits));
        zf = value == 0;
        const unsigned byte = value & 255;
        pf = ((0x9669u >> ((byte ^ (byte >> 4)) & 15)) & 1) != 0;
        flags_valid = cf_valid = true;
        return value;
    }
    U add(U a, U b, unsigned bits) {
        a &= mask(bits); b &= mask(bits);
        const U r = (a + b) & mask(bits);
        cf = r < a;
        of = bool(~(a ^ b) & (a ^ r) & sign(bits));
        return common(r, bits);
    }
    U sub(U a, U b, unsigned bits) {
        a &= mask(bits); b &= mask(bits);
        const U r = (a - b) & mask(bits);
        cf = a < b;
        of = bool((a ^ b) & (a ^ r) & sign(bits));
        return common(r, bits);
    }
    U logic(U value, unsigned bits) {
        cf = of = false;
        return common(value, bits);
    }
    U inc(U value, unsigned bits, bool decrement) {
        const bool saved = cf, valid = cf_valid;
        const U result = decrement ? sub(value, 1, bits) : add(value, 1, bits);
        cf = saved;
        cf_valid = valid;
        return result;
    }
    void require_flags(bool carry) const {
        if (!flags_valid || (carry && !cf_valid))
            std::abort();
    }
};
constexpr U signed_extend(U value, unsigned bits) {
    return ((value & mask(bits)) ^ sign(bits)) - sign(bits);
}
}
