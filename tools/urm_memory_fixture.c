#include <stdint.h>
#define EXPORT __declspec(dllexport)
static volatile uint64_t counter = 0x1122334455667788ULL;
static volatile uint64_t zeroed;
static volatile uint64_t * volatile pointer = &counter;
EXPORT uint64_t probe_read(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { return counter+a; }
EXPORT uint64_t probe_write(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { counter=a; return counter; }
EXPORT uint64_t probe_pointer(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { return *pointer+b; }
EXPORT uint64_t probe_equal(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { return pointer==&counter; }
EXPORT uint64_t probe_zero(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { uint64_t old=zeroed; zeroed=a; return old; }
