// SteamBridge forwarding protocol (V19.9), shared by the phone runtime (w32_steam_api.cpp) and the PC host.
//
// Personal-use forwarding of the game's steam_api64 calls to the official steam_api64.dll on the user's PC.
// The host only answers inside a Steam session that the Steam client itself started for the authorized app
// (SteamAppId in its environment); it never picks the app, never forges a value and never stores credentials.
#pragma once
#include <cstdint>
#include "sb_proto.h"

namespace sbf {
using sb::Status;
using sb::ST_OK;
using sb::ST_STEAM_UNAVAILABLE;
using sb::ST_NOT_ALLOWED;
using sb::ST_BAD_REQUEST;

// Operations added to sb::Op for forwarding (only accepted by a host started with --forward).
enum : uint8_t {
    OP_FWD_CALL = 12,      // generic flat call (see host_forward.cpp for the layout)
    OP_FWD_INIT = 13,      // -> u8 ok, u32 session app id   (SteamAPI_Init of the game)
    OP_FWD_RESTART = 14,   // u32 app -> u8 restart_needed   (SteamAPI_RestartAppIfNecessary of the game)
    OP_FWD_SHUTDOWN = 15,  // -> ()                         (SteamAPI_Shutdown of the game)
    OP_FWD_PUMP = 16,      // i32 pipe -> u32 count, count x (i32 user, i32 id, bytes data, u8 has_result,
                           //   [u64 call, i32 expected id, u8 failed, bytes result])
};

// Argument tags on the wire.
enum : uint8_t { T_VAL = 0, T_NULL = 1, T_IN = 2, T_INOUT = 3, T_OUT = 4, T_STR = 5 };
// Return kinds (must match gen_forward.py RKIND).
enum : uint8_t { R_VOID = 0, R_INT, R_F32, R_F64, R_STR, R_OPAQUE, R_INNER, R_STRUCT };
// Parameter kinds of the phone table (must match gen_forward.py KIND).
enum : uint8_t { P_INT = 0, P_F32, P_F64, P_STR, P_IN, P_INOUT, P_OUT, P_BYVAL, P_OPAQUE };

constexpr uint32_t MAX_BUFFER = 48 * 1024;      // one argument; a frame is at most 64 KiB
constexpr uint32_t STEAM_API_CALL_COMPLETED = 703;  // SteamAPICallCompleted_t::k_iCallback

#if defined(_WIN32) || defined(SB_LINUX_HOST)
// host_forward.cpp (Windows host: steam_api64.dll; V22 Linux ARM64 host: libsteam_api.so handle from dlopen)
}  // namespace sbf
#include <string>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
namespace sbf { typedef HMODULE SbLib; }
#else
namespace sbf { typedef void* SbLib; }
#endif
namespace sbf {
Status forward_call(SbLib dll, const uint8_t* p, size_t n, std::vector<uint8_t>& out, std::string& name);
std::size_t forward_table_size();
#ifndef _WIN32
bool callback_to_win(int id, std::vector<uint8_t>& data);
#endif
#endif
}  // namespace sbf
