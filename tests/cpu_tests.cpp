#include "test_suite.hpp"

#include "winemu/cpu.hpp"
#include "winemu/error.hpp"
#include "winemu/memory.hpp"

#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numbers>
#include <vector>

namespace winemu::tests {

void test_cpu_loop() {
    winemu::Memory memory;
    memory.map(0x200000000ULL, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(0x300000000ULL, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0xb9, 0x0a, 0,    0,    0,    0x31, 0xc0, 0x01, 0xc8, 0x83, 0xe9, 0x01,
        0x75, 0xf9, 0x0f, 0xae, 0xe8, 0x0f, 0xae, 0xf0, 0x0f, 0xae, 0xf8, 0xc3,
    };
    memory.write(0x200000000ULL, code);
    memory.write64(0x300000ff8ULL, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(0x200000000ULL, 0x300000ff8ULL);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rax) == 55, "CPU loop sum result");
    require(cpu.instructions() == 36, "LFENCE/MFENCE/SFENCE execute as ordered instructions");
}

void test_cpu_32bit_mode() {
    constexpr std::uint64_t code_address = 0x10000000;
    constexpr std::uint64_t stack_address = 0x20000000;
    constexpr std::uint64_t fs_base = 0x30000000;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "x86 code");
    memory.map(stack_address, 0x1000, winemu::Read | winemu::Write, "x86 stack");
    memory.map(fs_base, 0x1000, winemu::Read | winemu::Write, "x86 fs");
    const std::uint8_t code[] = {
        0x8b, 0x05, 0x00, 0x01, 0x00, 0x10,       // mov eax, [10000100h]
        0x40,                                     // inc eax (not a REX prefix in x86 mode)
        0x50,                                     // push eax
        0x59,                                     // pop ecx
        0x94,                                     // xchg eax, esp
        0x94,                                     // xchg eax, esp (restore both registers)
        0x9b,                                     // wait/fwait with no pending x87 exception
        0xa3, 0x04, 0x01, 0x00, 0x10,             // mov [10000104h], eax
        0x64, 0x8b, 0x15, 0x10, 0,    0,    0,    // mov edx, fs:[10h]
        0xd9, 0x3d, 0x08, 0x01, 0x00, 0x10,       // fnstcw [10000108h]
        0xd9, 0x2d, 0x0c, 0x01, 0x00, 0x10,       // fldcw [1000010ch]
        0xd9, 0x3d, 0x10, 0x01, 0x00, 0x10,       // fnstcw [10000110h]
        0xdb, 0xe2,                               // fnclex
        0x9c, 0x5b, 0x53, 0x9d,                   // pushfd; pop ebx; push ebx; popfd
        0xdb, 0x05, 0x20, 0x01, 0x00, 0x10,       // fild dword ptr [10000120h]
        0xdc, 0x0d, 0x28, 0x01, 0x00, 0x10,       // fmul qword ptr [10000128h]
        0xdd, 0x1d, 0x30, 0x01, 0x00, 0x10,       // fstp qword ptr [10000130h]
        0xdb, 0x05, 0x20, 0x01, 0x00, 0x10,       // fild dword ptr [10000120h]
        0xd8, 0x35, 0x38, 0x01, 0x00, 0x10,       // fdiv dword ptr [10000138h]
        0xdd, 0x1d, 0x40, 0x01, 0x00, 0x10,       // fstp qword ptr [10000140h]
        0x0f, 0xae, 0x1d, 0x48, 0x01, 0x00, 0x10, // stmxcsr [10000148h]
        0xd9, 0x05, 0x50, 0x01, 0x00, 0x10,       // fld dword ptr [10000150h]
        0xd9, 0xff,                               // fcos
        0xdd, 0x1d, 0x58, 0x01, 0x00, 0x10,       // fstp qword ptr [10000158h]
        0xd9, 0x05, 0x50, 0x01, 0x00, 0x10,       // fld dword ptr [10000150h]
        0xd9, 0xfe,                               // fsin
        0xdd, 0x1d, 0x60, 0x01, 0x00, 0x10,       // fstp qword ptr [10000160h]
        0xd9, 0xee,                               // fldz
        0xdd, 0x1d, 0x68, 0x01, 0x00, 0x10,       // fstp qword ptr [10000168h]
        0xd9, 0xe8,                               // fld1
        0xdd, 0x1d, 0x70, 0x01, 0x00, 0x10,       // fstp qword ptr [10000170h]
        0xbf, 0x80, 0x01, 0x00, 0x10,             // mov edi, 10000180h
        0xb9, 0x04, 0x00, 0x00, 0x00,             // mov ecx, 4
        0x31, 0xc0,                               // xor eax, eax
        0xf2, 0xae,                               // repne scasb
        0x89, 0x3d, 0x78, 0x01, 0x00, 0x10,       // mov [10000178h], edi
        0x89, 0x0d, 0x7c, 0x01, 0x00, 0x10,       // mov [1000017ch], ecx
        0xb9, 0x2a, 0x00, 0x00, 0x00,             // restore ecx result
        0xdf, 0xe0, 0x9f, 0x9e,                   // fnstsw ax; lahf; sahf
        0x66, 0x8c, 0x05, 0x90, 0x01, 0x00, 0x10, // mov [10000190h], es
        0x66, 0x8c, 0x25, 0x92, 0x01, 0x00, 0x10, // mov [10000192h], fs
        0x8c, 0xd0,                               // mov eax, ss (zero-extended register form)
        0xa3, 0x94, 0x01, 0x00, 0x10,             // mov [10000194h], eax
        0xb8, 0x2a, 0x00, 0x00, 0x00,             // restore eax result
        0xc3,
    };
    memory.write(code_address, code);
    memory.write32(code_address + 0x100, 41);
    memory.write32(fs_base + 0x10, 0x12345678);
    memory.write16(code_address + 0x10c, 0x027f);
    memory.write32(code_address + 0x120, 3);
    memory.write64(code_address + 0x128, std::bit_cast<std::uint64_t>(2.5));
    memory.write32(code_address + 0x138, std::bit_cast<std::uint32_t>(1.5f));
    memory.write32(code_address + 0x150, 0);
    memory.write(code_address + 0x180, std::array<std::uint8_t, 4>{'a', 'b', 0, 'c'});
    memory.write32(stack_address + 0xffc, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, stack_address + 0xffc, false);
    cpu.set_fs_base(fs_base);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rax) == 42, "x86 absolute addressing and INC");
    require(cpu.reg(winemu::Rcx) == 42, "x86 4-byte push/pop");
    require(cpu.reg(winemu::Rsp) == stack_address + 0x1000, "x86 XCHG register family");
    require(memory.read32(code_address + 0x104) == 42, "x86 moffs store");
    require(cpu.reg(winemu::Rdx) == 0x12345678, "x86 FS segment addressing");
    require(memory.read16(code_address + 0x108) == 0x037f, "x87 default control word");
    require(memory.read16(code_address + 0x110) == 0x027f, "x87 FLDCW/FNSTCW round trip");
    require(memory.read64(code_address + 0x130) == std::bit_cast<std::uint64_t>(7.5),
            "x87 integer load, multiply, and store");
    require(memory.read64(code_address + 0x140) == std::bit_cast<std::uint64_t>(2.0),
            "x87 single-precision memory division");
    require(memory.read32(code_address + 0x148) == 0x1f80, "default MXCSR state");
    require(memory.read64(code_address + 0x158) == std::bit_cast<std::uint64_t>(1.0), "x87 FCOS");
    require(memory.read64(code_address + 0x160) == 0, "x87 FSIN");
    require(memory.read64(code_address + 0x168) == 0, "x87 FLDZ");
    require(memory.read64(code_address + 0x170) == std::bit_cast<std::uint64_t>(1.0), "x87 FLD1");
    require(memory.read32(code_address + 0x178) == code_address + 0x183,
            "REPNE SCASB destination advance");
    require(memory.read32(code_address + 0x17c) == 1, "REPNE SCASB remaining count");
    require(memory.read16(code_address + 0x190) == 0x2b, "MOV stores x86 ES selector to memory");
    require(memory.read16(code_address + 0x192) == 0x53, "MOV stores x86 FS selector to memory");
    require(memory.read32(code_address + 0x194) == 0x2b,
            "MOV zero extends x86 SS selector to register");

    const std::uint8_t invalid_segment[] = {0x8c, 0xf0}; // segment-register field 6 is invalid
    memory.write(code_address + 0x200, invalid_segment);
    cpu.reset(code_address + 0x200, stack_address + 0xffc, false);
    bool rejected_segment = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected_segment = true;
    }
    require(rejected_segment, "MOV rejects reserved segment-register encoding");

    const std::uint8_t pop_memory[] = {0x8f, 0x05, 0xa0, 0x01, 0x00, 0x10};
    memory.write(code_address + 0x210, pop_memory);
    memory.write32(stack_address + 0xff8, 0x89abcdef);
    cpu.reset(code_address + 0x210, stack_address + 0xff8, false);
    cpu.step();
    require(memory.read32(code_address + 0x1a0) == 0x89abcdef,
            "POP stores a dword into an x86 memory operand");
    require(cpu.reg(winemu::Rsp) == stack_address + 0xffc, "POP advances the x86 stack");

    const std::uint8_t pop_register[] = {0x8f, 0xc1};
    memory.write(code_address + 0x220, pop_register);
    memory.write32(stack_address + 0xff8, 0x12345678);
    cpu.reset(code_address + 0x220, stack_address + 0xff8, false);
    cpu.step();
    require(cpu.reg(winemu::Rcx) == 0x12345678, "POP writes an x86 register operand");

    const std::uint8_t pop_word[] = {0x66, 0x8f, 0xc2};
    memory.write(code_address + 0x230, pop_word);
    memory.write16(stack_address + 0xffa, 0x7654);
    cpu.reset(code_address + 0x230, stack_address + 0xffa, false);
    cpu.set_reg(winemu::Rdx, 0x12340000);
    cpu.step();
    require(cpu.reg(winemu::Rdx) == 0x12347654 && cpu.reg(winemu::Rsp) == stack_address + 0xffc,
            "operand-size POP preserves upper register bits and advances by two");

    const std::uint8_t pop_stack_relative[] = {0x8f, 0x04, 0x24};
    memory.write(code_address + 0x240, pop_stack_relative);
    memory.write32(stack_address + 0xff8, 0x0badc0de);
    cpu.reset(code_address + 0x240, stack_address + 0xff8, false);
    cpu.step();
    require(memory.read32(stack_address + 0xffc) == 0x0badc0de,
            "POP computes an ESP-based destination after advancing the stack");

    const std::uint8_t invalid_pop[] = {0x8f, 0xc8}; // only ModRM group 0 is defined
    memory.write(code_address + 0x250, invalid_pop);
    cpu.reset(code_address + 0x250, stack_address + 0xff8, false);
    bool rejected_pop = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected_pop = true;
    }
    require(rejected_pop, "POP rejects reserved ModRM groups");
}

void test_double_shifts() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);

    const std::uint8_t shld_cl[] = {0x0f, 0xa5, 0xc2}; // shld edx, eax, cl
    memory.write(code_address, shld_cl);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rax, 0xaabbccdd);
    cpu.set_reg(winemu::Rdx, 0x11223344);
    cpu.set_reg(winemu::Rcx, 8);
    cpu.step();
    require(cpu.reg(winemu::Rdx) == 0x223344aa, "SHLD CL dword result");
    require((cpu.flags() & 1) != 0, "SHLD carry flag");

    const std::uint8_t shrd_immediate[] = {0x48, 0x0f, 0xac, 0xd0, 0x08};
    memory.write(code_address + 0x10, shrd_immediate); // shrd rax, rdx, 8
    cpu.reset(code_address + 0x10, data_address + 0xff8);
    cpu.set_reg(winemu::Rax, 0x1122334455667788ULL);
    cpu.set_reg(winemu::Rdx, 0xaabbccddeeff0011ULL);
    cpu.step();
    require(cpu.reg(winemu::Rax) == 0x1111223344556677ULL, "SHRD immediate qword result");

    const std::uint8_t shld_memory[] = {0x66, 0x0f, 0xa4, 0x07, 0x04};
    memory.write(code_address + 0x20, shld_memory); // shld word ptr [rdi], ax, 4
    memory.write16(data_address, 0x1234);
    cpu.reset(code_address + 0x20, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rax, 0xabcd);
    cpu.step();
    require(memory.read16(data_address) == 0x234a, "SHLD word memory result");

    memory.write(code_address + 0x30, shld_cl);
    cpu.reset(code_address + 0x30, data_address + 0xff8);
    cpu.set_reg(winemu::Rax, 0xaabbccdd);
    cpu.set_reg(winemu::Rdx, 0x11223344);
    cpu.set_reg(winemu::Rcx, 0);
    cpu.set_reg(winemu::Rbx, 0);
    cpu.step();
    require(cpu.reg(winemu::Rdx) == 0x11223344 && cpu.flags() == 2,
            "zero-count SHLD preserves destination and flags");
}

void test_x87_pop_arithmetic() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    memory.write64(data_address, std::bit_cast<std::uint64_t>(2.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(3.0));

    const auto run = [&](std::uint8_t operation, std::uint64_t offset) {
        const std::uint8_t code[] = {
            0xdd, 0x07,                                         // fld qword ptr [rdi]
            0xdd, 0x47,      0x08,                              // fld qword ptr [rdi+8]
            0xde, operation,                                    // arithmetic-and-pop ST(1), ST(0)
            0xdd, 0x5f,      static_cast<std::uint8_t>(offset), // fstp qword ptr [rdi+offset]
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 4; ++instruction) {
            cpu.step();
        }
        return std::bit_cast<double>(memory.read64(data_address + offset));
    };

    require(run(0xc1, 0x20) == 5.0, "x87 FADDP result and pop");
    require(run(0xc9, 0x28) == 6.0, "x87 FMULP result and pop");
    require(run(0xe1, 0x30) == 1.0, "x87 FSUBRP result and pop");
    require(run(0xe9, 0x38) == -1.0, "x87 FSUBP result and pop");
    require(run(0xf1, 0x40) == 1.5, "x87 FDIVRP result and pop");
    require(run(0xf9, 0x48) == 2.0 / 3.0, "x87 FDIVP result and pop");
}

void test_x87_sign_operations() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xd9, 0x07,       // fld dword ptr [rdi]
        0xd9, 0xe0,       // fchs
        0xdd, 0x5f, 0x08, // fstp qword ptr [rdi+8]
        0xd9, 0x47, 0x04, // fld dword ptr [rdi+4]
        0xd9, 0xe1,       // fabs
        0xdd, 0x5f, 0x10, // fstp qword ptr [rdi+10h]
    };
    memory.write(code_address, code);
    memory.write32(data_address, std::bit_cast<std::uint32_t>(2.5f));
    memory.write32(data_address + 4, std::bit_cast<std::uint32_t>(-3.75f));
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 6; ++instruction) {
        cpu.step();
    }
    require(memory.read64(data_address + 8) == std::bit_cast<std::uint64_t>(-2.5), "x87 FCHS");
    require(memory.read64(data_address + 0x10) == std::bit_cast<std::uint64_t>(3.75), "x87 FABS");

    const std::uint8_t underflow[] = {0xd9, 0xe0};
    memory.write(code_address, underflow);
    cpu.reset(code_address, data_address + 0xff8);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 unary sign operations reject stack underflow");
}

void test_x87_stack_exchange() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xd9, 0x07,       // fld dword ptr [rdi]
        0xd9, 0x47, 0x04, // fld dword ptr [rdi+4]
        0xd9, 0xc9,       // fxch st(1)
        0xdd, 0x5f, 0x08, // fstp qword ptr [rdi+8]
        0xdd, 0x5f, 0x10, // fstp qword ptr [rdi+10h]
    };
    memory.write(code_address, code);
    memory.write32(data_address, std::bit_cast<std::uint32_t>(1.25f));
    memory.write32(data_address + 4, std::bit_cast<std::uint32_t>(9.5f));
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 5; ++instruction) {
        cpu.step();
    }
    require(memory.read64(data_address + 8) == std::bit_cast<std::uint64_t>(1.25),
            "x87 FXCH moves the selected register to ST(0)");
    require(memory.read64(data_address + 0x10) == std::bit_cast<std::uint64_t>(9.5),
            "x87 FXCH preserves the prior ST(0)");

    const std::uint8_t underflow[] = {0xd9, 0x07, 0xd9, 0xc9};
    memory.write(code_address, underflow);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.step();
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 FXCH rejects an unavailable stack register");
}

void test_x87_double_arithmetic() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    memory.write64(data_address, std::bit_cast<std::uint64_t>(6.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(2.0));
    winemu::Cpu cpu(memory);

    const auto run_register = [&](std::uint8_t operation, std::uint8_t offset) {
        const std::uint8_t code[] = {
            0xdd, 0x07,              // fld qword ptr [rdi]
            0xdd, 0x47,      0x08,   // fld qword ptr [rdi+8]
            0xdc, operation,         // arithmetic ST(1), ST(0)
            0xd9, 0xc9,              // fxch st(1)
            0xdd, 0x5f,      offset, // fstp qword ptr [rdi+offset]
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 5; ++instruction) {
            cpu.step();
        }
        return std::bit_cast<double>(memory.read64(data_address + offset));
    };
    const auto run_memory = [&](std::uint8_t operation, std::uint8_t offset) {
        const std::uint8_t code[] = {
            0xdd, 0x07,              // fld qword ptr [rdi]
            0xdc, operation, 0x08,   // arithmetic qword ptr [rdi+8]
            0xdd, 0x5f,      offset, // fstp qword ptr [rdi+offset]
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 3; ++instruction) {
            cpu.step();
        }
        return std::bit_cast<double>(memory.read64(data_address + offset));
    };

    require(run_register(0xc1, 0x20) == 8.0, "x87 register FADD");
    require(run_register(0xc9, 0x28) == 12.0, "x87 register FMUL");
    require(run_register(0xe1, 0x30) == -4.0, "x87 register FSUBR");
    require(run_register(0xe9, 0x38) == 4.0, "x87 register FSUB");
    require(run_register(0xf1, 0x40) == 1.0 / 3.0, "x87 register FDIVR");
    require(run_register(0xf9, 0x48) == 3.0, "x87 register FDIV");
    require(run_memory(0x47, 0x50) == 8.0, "x87 double-memory FADD");
    require(run_memory(0x4f, 0x58) == 12.0, "x87 double-memory FMUL");
    require(run_memory(0x67, 0x60) == 4.0, "x87 double-memory FSUB");
    require(run_memory(0x6f, 0x68) == -4.0, "x87 double-memory FSUBR");
    require(run_memory(0x77, 0x70) == 3.0, "x87 double-memory FDIV");
    require(run_memory(0x7f, 0x78) == 1.0 / 3.0, "x87 double-memory FDIVR");
}

void test_x87_square_root() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xdd, 0x07,       // fld qword ptr [rdi]
        0xd9, 0xfa,       // fsqrt
        0xdd, 0x5f, 0x08, // fstp qword ptr [rdi+8]
    };
    memory.write(code_address, code);
    winemu::Cpu cpu(memory);
    const auto run = [&](double input) {
        memory.write64(data_address, std::bit_cast<std::uint64_t>(input));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        cpu.step();
        cpu.step();
        cpu.step();
        return std::bit_cast<double>(memory.read64(data_address + 8));
    };
    require(run(81.0) == 9.0, "x87 FSQRT positive result");
    require(std::signbit(run(-0.0)), "x87 FSQRT preserves negative zero");
    require(std::isnan(run(-1.0)), "x87 FSQRT masked-invalid result");

    const std::uint8_t underflow[] = {0xd9, 0xfa};
    memory.write(code_address, underflow);
    cpu.reset(code_address, data_address + 0xff8);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 FSQRT rejects stack underflow");
}

void test_x87_comparison_status() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);

    const auto compare = [&](double left, double right) {
        const std::uint8_t code[] = {
            0xdd, 0x07,       // fld qword ptr [rdi]
            0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
            0xdd, 0xe1,       // fucom st(1)
            0xdf, 0xe0,       // fnstsw ax
        };
        memory.write(code_address, code);
        memory.write64(data_address, std::bit_cast<std::uint64_t>(right));
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(left));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 4; ++instruction) {
            cpu.step();
        }
        return static_cast<std::uint16_t>(cpu.reg(winemu::Rax));
    };
    constexpr std::uint16_t conditions = 0x4500;
    require((compare(3.0, 2.0) & conditions) == 0, "x87 FUCOM greater status");
    require((compare(2.0, 3.0) & conditions) == 0x0100, "x87 FUCOM less status");
    require((compare(3.0, 3.0) & conditions) == 0x4000, "x87 FUCOM equal status");
    require((compare(std::numeric_limits<double>::quiet_NaN(), 3.0) & conditions) == 0x4500,
            "x87 FUCOM unordered status");
    require((compare(3.0, 2.0) & 0x3800) == 0x3000, "x87 status reports physical TOP");

    const std::uint8_t pop_compare[] = {
        0xdd, 0x07,       // fld qword ptr [rdi]
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xdd, 0xe9,       // fucomp st(1)
        0xdf, 0xe0,       // fnstsw ax
    };
    memory.write(code_address, pop_compare);
    memory.write64(data_address, std::bit_cast<std::uint64_t>(2.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(7.0));
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 4; ++instruction) {
        cpu.step();
    }
    require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 FUCOMP pops one stack entry");

    const std::uint8_t register_store[] = {
        0xdd, 0x07,       // fld qword ptr [rdi]
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xdd, 0xd9,       // fstp st(1)
        0xdd, 0x5f, 0x10, // fstp qword ptr [rdi+10h]
    };
    memory.write(code_address, register_store);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 4; ++instruction) {
        cpu.step();
    }
    require(memory.read64(data_address + 0x10) == std::bit_cast<std::uint64_t>(7.0),
            "x87 register FSTP copies ST(0) before popping");

    const auto compare_flags = [&](std::uint8_t opcode, std::uint8_t modrm, double left,
                                   double right) {
        const std::uint8_t code[] = {
            0xdd,   0x07,        // fld qword ptr [rdi]
            0xdd,   0x47,  0x08, // fld qword ptr [rdi+8]
            opcode, modrm,       // f[u]comi[p] st, st(1)
        };
        memory.write(code_address, code);
        memory.write64(data_address, std::bit_cast<std::uint64_t>(right));
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(left));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        cpu.step();
        cpu.step();
        cpu.step();
        return cpu.flags();
    };
    constexpr std::uint64_t integer_conditions = (1ULL << 0) | (1ULL << 2) | (1ULL << 6);
    for (const auto [opcode, modrm] : {std::pair{std::uint8_t{0xdb}, std::uint8_t{0xe9}},
                                       std::pair{std::uint8_t{0xdb}, std::uint8_t{0xf1}},
                                       std::pair{std::uint8_t{0xdf}, std::uint8_t{0xe9}},
                                       std::pair{std::uint8_t{0xdf}, std::uint8_t{0xf1}}}) {
        require((compare_flags(opcode, modrm, 3.0, 2.0) & integer_conditions) == 0,
                "x87 FCOMI greater integer flags");
        require((compare_flags(opcode, modrm, 2.0, 3.0) & integer_conditions) == 1,
                "x87 FCOMI less integer flags");
        require((compare_flags(opcode, modrm, 3.0, 3.0) & integer_conditions) == (1ULL << 6),
                "x87 FCOMI equal integer flags");
        require((compare_flags(opcode, modrm, std::numeric_limits<double>::quiet_NaN(), 3.0) &
                 integer_conditions) == integer_conditions,
                "x87 FCOMI unordered integer flags");
    }
    const std::uint8_t pop_integer_compare[] = {
        0xdd, 0x07,       // fld qword ptr [rdi]
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xdf, 0xf1,       // fcomip st, st(1)
        0xdf, 0xe0,       // fnstsw ax
    };
    memory.write(code_address, pop_integer_compare);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 4; ++instruction) {
        cpu.step();
    }
    require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 FCOMIP pops one stack entry");

    const std::uint8_t double_memory_compare[] = {
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xdc, 0x1f,       // fcomp qword ptr [rdi]
        0xdf, 0xe0,       // fnstsw ax
    };
    memory.write(code_address, double_memory_compare);
    memory.write64(data_address, std::bit_cast<std::uint64_t>(7.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(2.0));
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.step();
    cpu.step();
    cpu.step();
    require((cpu.reg(winemu::Rax) & conditions) == 0x0100,
            "x87 DC FCOMP m64real comparison status");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0, "x87 DC FCOMP m64real pops its stack entry");
}

void test_x87_rounding() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xd9, 0x2f,       // fldcw word ptr [rdi]
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xd9, 0xfc,       // frndint
        0xdd, 0x5f, 0x10, // fstp qword ptr [rdi+10h]
    };
    memory.write(code_address, code);
    winemu::Cpu cpu(memory);
    const auto round = [&](std::uint16_t control, double value) {
        memory.write16(data_address, control);
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(value));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 4; ++instruction) {
            cpu.step();
        }
        return std::bit_cast<double>(memory.read64(data_address + 0x10));
    };
    require(round(0x037f, 2.75) == 3.0, "x87 FRNDINT round-to-nearest");
    require(round(0x077f, -2.25) == -3.0, "x87 FRNDINT round-down");
    require(round(0x0b7f, 2.25) == 3.0, "x87 FRNDINT round-up");
    require(round(0x0f7f, -2.75) == -2.0, "x87 FRNDINT truncate");

    const std::uint8_t underflow[] = {0xd9, 0xfc};
    memory.write(code_address, underflow);
    cpu.reset(code_address, data_address + 0xff8);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 FRNDINT rejects stack underflow");
}

void test_x87_register_arithmetic() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    memory.write64(data_address, std::bit_cast<std::uint64_t>(2.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(6.0));
    winemu::Cpu cpu(memory);
    const auto run = [&](std::uint8_t operation, std::uint8_t offset) {
        const std::uint8_t code[] = {
            0xdd, 0x07,              // fld qword ptr [rdi]
            0xdd, 0x47,      0x08,   // fld qword ptr [rdi+8]
            0xd8, operation,         // arithmetic ST(0), ST(1)
            0xdd, 0x5f,      offset, // fstp qword ptr [rdi+offset]
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 4; ++instruction) {
            cpu.step();
        }
        return std::bit_cast<double>(memory.read64(data_address + offset));
    };
    require(run(0xc1, 0x20) == 8.0, "x87 ST(0) register FADD");
    require(run(0xc9, 0x28) == 12.0, "x87 ST(0) register FMUL");
    require(run(0xe1, 0x30) == 4.0, "x87 ST(0) register FSUB");
    require(run(0xe9, 0x38) == -4.0, "x87 ST(0) register FSUBR");
    require(run(0xf1, 0x40) == 3.0, "x87 ST(0) register FDIV");
    require(run(0xf9, 0x48) == 1.0 / 3.0, "x87 ST(0) register FDIVR");

    const std::uint8_t compare_code[] = {
        0xdd, 0x07,       // fld qword ptr [rdi]
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xd8, 0xd9,       // fcomp st(1)
        0xdf, 0xe0,       // fnstsw ax
    };
    memory.write(code_address, compare_code);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 4; ++instruction) {
        cpu.step();
    }
    require((cpu.reg(winemu::Rax) & 0x4500) == 0, "x87 register FCOMP condition result");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 register FCOMP pops ST(0)");

    const std::uint8_t memory_compare[] = {
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8]
        0xd8, 0x5f, 0x10, // fcomp dword ptr [rdi+10h]
        0xdf, 0xe0,       // fnstsw ax
    };
    memory.write32(data_address + 0x10, std::bit_cast<std::uint32_t>(6.0f));
    memory.write(code_address, memory_compare);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 3; ++instruction) {
        cpu.step();
    }
    require((cpu.reg(winemu::Rax) & 0x4500) == 0x4000, "x87 memory FCOMP equal result");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0, "x87 memory FCOMP pops the final value");
}

void test_x87_integer_arithmetic() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    memory.write32(data_address, 8);
    memory.write32(data_address + 4, 2);
    winemu::Cpu cpu(memory);
    const auto run = [&](std::uint8_t operation, std::uint8_t output_offset) {
        const std::uint8_t code[] = {
            0xdb, 0x07,                     // fild dword ptr [rdi]
            0xda, operation, 0x04,          // integer arithmetic [rdi+4]
            0xdd, 0x5f,      output_offset, // fstp qword ptr [rdi+offset]
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        cpu.step();
        cpu.step();
        cpu.step();
        return std::bit_cast<double>(memory.read64(data_address + output_offset));
    };
    require(run(0x47, 0x20) == 10.0, "x87 FIADD m32int");
    require(run(0x4f, 0x28) == 16.0, "x87 FIMUL m32int");
    require(run(0x67, 0x30) == 6.0, "x87 FISUB m32int");
    require(run(0x6f, 0x38) == -6.0, "x87 FISUBR m32int");
    require(run(0x77, 0x40) == 4.0, "x87 FIDIV m32int");
    require(run(0x7f, 0x48) == 0.25, "x87 FIDIVR m32int");

    memory.write32(data_address + 4, 8);
    const auto compare = [&](std::uint8_t operation) {
        const std::uint8_t code[] = {
            0xdb, 0x07,            // fild dword ptr [rdi]
            0xda, operation, 0x04, // ficom/ficomp dword ptr [rdi+4]
            0xdf, 0xe0,            // fnstsw ax
        };
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        cpu.step();
        cpu.step();
        cpu.step();
        return static_cast<std::uint16_t>(cpu.reg(winemu::Rax));
    };
    require((compare(0x57) & 0x4500) == 0x4000, "x87 FICOM m32int equal status");
    require((compare(0x5f) & 0x7800) == 0x4000, "x87 FICOMP m32int status and pop");
}

void test_x87_integer_store() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    // Every case reloads the control word, loads one value, executes the store form, and
    // reports the status word so stack depth and exception flags are observable.
    const auto run = [&](const std::vector<std::uint8_t> &code, std::uint16_t control, double value,
                         unsigned instructions) {
        memory.write16(data_address, control);
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(value));
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < instructions; ++instruction) {
            cpu.step();
        }
        return static_cast<std::uint16_t>(cpu.reg(winemu::Rax));
    };
    const std::vector<std::uint8_t> fistp32{0xd9, 0x2f, 0xdd, 0x47, 0x08,
                                            0xdb, 0x5f, 0x10, 0xdf, 0xe0};
    const std::vector<std::uint8_t> fist32{0xd9, 0x2f, 0xdd, 0x47, 0x08,
                                           0xdb, 0x57, 0x10, 0xdf, 0xe0};
    const std::vector<std::uint8_t> fistp16{0xd9, 0x2f, 0xdd, 0x47, 0x08,
                                            0xdf, 0x5f, 0x12, 0xdf, 0xe0};
    const std::vector<std::uint8_t> fist16{0xd9, 0x2f, 0xdd, 0x47, 0x08,
                                           0xdf, 0x57, 0x12, 0xdf, 0xe0};
    const std::vector<std::uint8_t> fistp64{0xd9, 0x2f, 0xdd, 0x47, 0x08,
                                            0xdf, 0x7f, 0x18, 0xdf, 0xe0};

    run(fistp32, 0x037f, 2.5, 4);
    require(memory.read32(data_address + 0x10) == 2, "x87 FISTP m32int nearest-even");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0, "x87 FISTP m32int pops the stack");
    run(fist32, 0x037f, 2.5, 4);
    require(memory.read32(data_address + 0x10) == 2, "x87 FIST m32int stores");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 FIST m32int keeps the stack");
    run(fistp32, 0x077f, 2.5, 4);
    require(memory.read32(data_address + 0x10) == 2, "x87 FISTP m32int round-down");
    run(fistp32, 0x0b7f, 2.25, 4);
    require(memory.read32(data_address + 0x10) == 3, "x87 FISTP m32int round-up");
    run(fistp32, 0x0f7f, 2.75, 4);
    require(memory.read32(data_address + 0x10) == 2, "x87 FISTP m32int truncate");
    run(fistp32, 0x037f, -2.5, 4);
    require(memory.read32(data_address + 0x10) == 0xfffffffeU, "x87 FISTP m32int negative");
    run(fistp16, 0x037f, 12.75, 4);
    require(memory.read16(data_address + 0x12) == 13, "x87 FISTP m16int nearest-even");
    run(fist16, 0x037f, 12.75, 4);
    require(memory.read16(data_address + 0x12) == 13, "x87 FIST m16int stores");
    require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 FIST m16int keeps the stack");
    run(fistp64, 0x037f, 1234567890123.0, 4);
    require(memory.read64(data_address + 0x18) == 1234567890123ULL, "x87 FISTP m64int");
    const auto overflow = run(fistp32, 0x037f, 1e30, 4);
    require(memory.read32(data_address + 0x10) == 0x80000000U,
            "x87 FISTP m32int stores integer indefinite on overflow");
    require((overflow & 0x01) != 0, "x87 FISTP m32int sets the invalid-operation flag");
    require((overflow & 0x3800) == 0, "x87 FISTP m32int pops on masked overflow");
    run(fistp32, 0x037f, std::numeric_limits<double>::quiet_NaN(), 4);
    require(memory.read32(data_address + 0x10) == 0x80000000U,
            "x87 FISTP m32int stores integer indefinite for NaN");

    const std::vector<std::uint8_t> underflow{0xdb, 0x57, 0x10};
    memory.write(code_address, underflow);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 FIST rejects stack underflow");
}

void test_x87_fpatan() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xdd, 0x07,       // fld qword ptr [rdi] (y)
        0xdd, 0x47, 0x08, // fld qword ptr [rdi+8] (x)
        0xd9, 0xf3,       // fpatan
        0xdf, 0xe0,       // fnstsw ax
        0xdd, 0x5f, 0x10, // fstp qword ptr [rdi+10h]
    };
    memory.write(code_address, code);
    winemu::Cpu cpu(memory);
    const auto run = [&](double y, double x) {
        memory.write64(data_address, std::bit_cast<std::uint64_t>(y));
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(x));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 5; ++instruction) {
            cpu.step();
        }
        require((cpu.reg(winemu::Rax) & 0x3800) == 0x3800, "x87 FPATAN pops one stack entry");
        return std::bit_cast<double>(memory.read64(data_address + 0x10));
    };
    require(std::abs(run(1.0, 1.0) - std::numbers::pi / 4.0) < 1e-12, "x87 FPATAN first quadrant");
    require(std::abs(run(1.0, -1.0) - 3.0 * std::numbers::pi / 4.0) < 1e-12,
            "x87 FPATAN second quadrant");

    const std::uint8_t underflow_code[] = {0xdd, 0x07, 0xd9, 0xf3};
    memory.write(code_address, underflow_code);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.step();
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "x87 FPATAN rejects stack underflow");
}

void test_sse_compares() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    const auto run = [&](const std::vector<std::uint8_t> &code, unsigned instructions) {
        memory.write(code_address, code);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < instructions; ++instruction) {
            cpu.step();
        }
        return std::make_pair(memory.read64(data_address + 0x20),
                              memory.read64(data_address + 0x28));
    };
    const auto write_doubles = [&](double low, double high) {
        memory.write64(data_address, std::bit_cast<std::uint64_t>(low));
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(high));
    };
    const auto write_doubles_pair = [&](double first, double second) {
        memory.write64(data_address + 0x10, std::bit_cast<std::uint64_t>(first));
        memory.write64(data_address + 0x18, std::bit_cast<std::uint64_t>(second));
    };

    // Scalar double compares across the predicate set.
    const std::vector<std::uint8_t> cmpsd_eq{0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x10,
                                             0x4f, 0x08, 0xf2, 0x0f, 0xc2, 0xc1, 0x00,
                                             0xf3, 0x0f, 0x7f, 0x47, 0x20};
    write_doubles(2.0, 0.0);
    write_doubles_pair(3.0, 0.0);
    auto result = run(cmpsd_eq, 4);
    require(result.first == 0, "CMPSD EQ is false for 2.0/3.0");
    const std::vector<std::uint8_t> cmpsd_nle{0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x10,
                                              0x4f, 0x08, 0xf2, 0x0f, 0xc2, 0xc1, 0x06,
                                              0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmpsd_nle, 4);
    require(result.first == ~0ULL, "CMPSD NLE is true for 2.0/3.0");
    write_doubles(std::numeric_limits<double>::quiet_NaN(), 0.0);
    const std::vector<std::uint8_t> cmpsd_unord{0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x10,
                                                0x4f, 0x08, 0xf2, 0x0f, 0xc2, 0xc1, 0x03,
                                                0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmpsd_unord, 4);
    require(result.first == ~0ULL, "CMPSD UNORD is true for NaN");
    const std::vector<std::uint8_t> cmpsd_ord{0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x10,
                                              0x4f, 0x08, 0xf2, 0x0f, 0xc2, 0xc1, 0x07,
                                              0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmpsd_ord, 4);
    require(result.first == 0, "CMPSD ORD is false for NaN");

    // Scalar single compares preserve the untouched destination lanes.
    const auto write_floats = [&](std::uint32_t lane0, std::uint32_t lane1, std::uint32_t lane2,
                                  std::uint32_t lane3) {
        memory.write32(data_address, lane0);
        memory.write32(data_address + 4, lane1);
        memory.write32(data_address + 8, lane2);
        memory.write32(data_address + 12, lane3);
    };
    const auto single = std::bit_cast<std::uint32_t>(2.0f);
    write_floats(std::bit_cast<std::uint32_t>(1.0f), 0x41100000U, 0x41100000U, 0x41100000U);
    memory.write32(data_address + 0x10, single);
    const std::vector<std::uint8_t> cmpss_lt{0x0f, 0x10, 0x07, 0xf3, 0x0f, 0x10, 0x4f, 0x10, 0xf3,
                                             0x0f, 0xc2, 0xc1, 0x01, 0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmpss_lt, 4);
    require(result.first == 0x41100000'ffffffffULL, "CMPSS LT sets the first lane");
    require(result.second == 0x41100000'41100000ULL, "CMPSS preserves the upper lanes");

    // Packed double and single compares fill every lane with the mask.
    write_doubles(1.0, 5.0);
    write_doubles_pair(2.0, 4.0);
    const std::vector<std::uint8_t> cmppd_le{0x66, 0x0f, 0x10, 0x07, 0x66, 0x0f, 0x10,
                                             0x4f, 0x10, 0x66, 0x0f, 0xc2, 0xc1, 0x02,
                                             0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmppd_le, 4);
    require(result.first == ~0ULL && result.second == 0, "CMPPD LE compares both lanes");
    const auto single_pair = std::bit_cast<std::uint32_t>(1.0f);
    const auto single_other = std::bit_cast<std::uint32_t>(2.0f);
    const auto single_wide = std::bit_cast<std::uint32_t>(5.0f);
    const auto single_narrow = std::bit_cast<std::uint32_t>(4.0f);
    write_floats(single_pair, single_wide, single_pair, single_wide);
    memory.write32(data_address + 0x10, single_other);
    memory.write32(data_address + 0x14, single_narrow);
    memory.write32(data_address + 0x18, single_other);
    memory.write32(data_address + 0x1c, single_narrow);
    const std::vector<std::uint8_t> cmpps_le{0x0f, 0x10, 0x07, 0x0f, 0x10, 0x4f, 0x10, 0x0f,
                                             0xc2, 0xc1, 0x02, 0xf3, 0x0f, 0x7f, 0x47, 0x20};
    result = run(cmpps_le, 4);
    require(result.first == 0x00000000'ffffffffULL, "CMPPS LE fills the low half per lane");
    require(result.second == 0x00000000'ffffffffULL, "CMPPS LE fills the high half per lane");

    // A scalar double compare with a memory operand reads only its eight bytes.
    memory.write64(data_address + 0xff0, std::bit_cast<std::uint64_t>(4.0));
    const std::vector<std::uint8_t> cmpsd_memory{
        0xf2, 0x0f, 0x10, 0x07,                               // movsd xmm0, [rdi]
        0xf2, 0x0f, 0xc2, 0x87, 0xf0, 0x0f, 0x00, 0x00, 0x01, // cmpsd xmm0, [rdi+0ff0h], 1
        0xf3, 0x0f, 0x7f, 0x47, 0x20};                        // movdqu [rdi+20h], xmm0
    write_doubles(2.0, 0.0);
    result = run(cmpsd_memory, 3);
    require(result.first == ~0ULL, "CMPSD memory operand compares at a page boundary");

    // Predicates above 7 are architecturally invalid.
    const std::vector<std::uint8_t> cmpsd_bad{0xf2, 0x0f, 0x10, 0x07, 0xf2, 0x0f, 0x10,
                                              0x4f, 0x08, 0xf2, 0x0f, 0xc2, 0xc1, 0x08};
    memory.write(code_address, cmpsd_bad);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    bool rejected = false;
    try {
        for (unsigned instruction = 0; instruction < 3; ++instruction) {
            cpu.step();
        }
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "CMPSD rejects reserved predicates");
}

void test_unpck() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    // Interleave halves from two loaded vectors and store all four spellings.
    const std::vector<std::uint8_t> code{
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x0f, 0x10, 0x4f, 0x10,       // movups xmm1, [rdi+10h]
        0x66, 0x0f, 0x14, 0xc1,       // unpcklpd xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x47, 0x20, // movdqu [rdi+20h], xmm0
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x66, 0x0f, 0x15, 0xc1,       // unpckhpd xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x47, 0x30, // movdqu [rdi+30h], xmm0
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x0f, 0x15, 0xc1,             // unpckhps xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x47, 0x40, // movdqu [rdi+40h], xmm0
    };
    memory.write(code_address, code);
    const auto write_lanes = [&](std::uint32_t a, std::uint32_t b, std::uint32_t c, std::uint32_t d,
                                 std::uint64_t offset) {
        memory.write32(data_address + offset, a);
        memory.write32(data_address + offset + 4, b);
        memory.write32(data_address + offset + 8, c);
        memory.write32(data_address + offset + 12, d);
    };
    write_lanes(0x10, 0x20, 0x30, 0x40, 0);
    write_lanes(0x50, 0x60, 0x70, 0x80, 0x10);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 10; ++instruction) {
        cpu.step();
    }
    require(memory.read32(data_address + 0x20) == 0x10 &&
                memory.read32(data_address + 0x28) == 0x50,
            "UNPCKLPD interleaves the low halves");
    require(memory.read32(data_address + 0x30) == 0x30 &&
                memory.read32(data_address + 0x34) == 0x40,
            "UNPCKHPD interleaves the high halves");
    require(memory.read32(data_address + 0x40) == 0x30 &&
                memory.read32(data_address + 0x44) == 0x70,
            "UNPCKHPS interleaves the high single lanes");
}

void test_cvtsd2si() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    // Load the MXCSR rounding control, load a double, round-convert, and store the result.
    const std::vector<std::uint8_t> code{0x0f, 0xae, 0x17,             // ldmxcsr [rdi]
                                         0xf2, 0x0f, 0x10, 0x47, 0x08, // movsd xmm0, [rdi+8]
                                         0xf2, 0x0f, 0x2d, 0xd0,       // cvtsd2si edx, xmm0
                                         0x89, 0x57, 0x20};            // mov [rdi+20h], edx
    memory.write(code_address, code);
    const auto run = [&](std::uint32_t mxcsr, double value) {
        memory.write32(data_address, mxcsr);
        memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(value));
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        for (unsigned instruction = 0; instruction < 4; ++instruction) {
            cpu.step();
        }
        return memory.read32(data_address + 0x20);
    };
    require(run(0x1f80, 2.5) == 2, "CVTSD2SI rounds 2.5 to nearest-even 2");
    require(run(0x1f80, 3.5) == 4, "CVTSD2SI rounds 3.5 to nearest-even 4");
    require(run(0x3f80, 2.5) == 2, "CVTSD2SI rounds down with MXCSR control 1");
    require(run(0x5f80, 2.5) == 3, "CVTSD2SI rounds up with MXCSR control 2");
    require(run(0x7f80, 2.9) == 2, "CVTSD2SI truncates with MXCSR control 3");
    require(run(0x1f80, -2.5) == 0xfffffffeU, "CVTSD2SI rounds -2.5 to nearest-even -2");
    require(run(0x1f80, 1e30) == 0x80000000U,
            "CVTSD2SI stores integer indefinite on 32-bit overflow");
    require(run(0x1f80, std::numeric_limits<double>::quiet_NaN()) == 0x80000000U,
            "CVTSD2SI stores integer indefinite for NaN");
}

void test_movlpd_movhpd() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::vector<std::uint8_t> code{
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x66, 0x0f, 0x12, 0x4f, 0x10, // movlpd xmm1, [rdi+10h]
        0x66, 0x0f, 0x16, 0x4f, 0x18, // movhpd xmm1, [rdi+18h]
        0x66, 0x0f, 0x13, 0x4f, 0x20, // movlpd [rdi+20h], xmm1
        0x66, 0x0f, 0x17, 0x4f, 0x28, // movhpd [rdi+28h], xmm1
    };
    memory.write(code_address, code);
    memory.write64(data_address, std::bit_cast<std::uint64_t>(1.0));
    memory.write64(data_address + 8, std::bit_cast<std::uint64_t>(2.0));
    memory.write64(data_address + 0x10, std::bit_cast<std::uint64_t>(3.0));
    memory.write64(data_address + 0x18, std::bit_cast<std::uint64_t>(4.0));
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 5; ++instruction) {
        cpu.step();
    }
    require(std::bit_cast<double>(memory.read64(data_address + 0x20)) == 3.0,
            "MOVLPD stores the low quadword");
    require(std::bit_cast<double>(memory.read64(data_address + 0x28)) == 4.0,
            "MOVHPD stores the high quadword");

    // The register forms are reserved and must fail closed.
    const std::vector<std::uint8_t> reserved{0x66, 0x0f, 0x12, 0xc1};
    memory.write(code_address, reserved);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "MOVLPD rejects the reserved register form");
}

void test_movss_forms() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::vector<std::uint8_t> code{
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0xf3, 0x0f, 0x10, 0x4f, 0x20, // movss xmm1, [rdi+20h]
        0x0f, 0x11, 0x4f, 0x30,       // movups [rdi+30h], xmm1
        0x0f, 0x10, 0x4f, 0x10,       // movups xmm1, [rdi+10h]
        0xf3, 0x0f, 0x10, 0xc8,       // movss xmm1, xmm0
        0x0f, 0x11, 0x4f, 0x40,       // movups [rdi+40h], xmm1
    };
    memory.write(code_address, code);
    memory.write64(data_address, 0x1122334455667788ULL);
    memory.write64(data_address + 8, 0x99aabbccddeeff00ULL);
    memory.write64(data_address + 0x10, 0x0123456789abcdefULL);
    memory.write64(data_address + 0x18, 0xfedcba9876543210ULL);
    memory.write32(data_address + 0x20, 0x0badc0de);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 6; ++instruction) {
        cpu.step();
    }
    require(memory.read32(data_address + 0x30) == 0x0badc0de &&
                memory.read64(data_address + 0x34) == 0 && memory.read32(data_address + 0x3c) == 0,
            "MOVSS memory load clears destination bits 127:32");
    require(memory.read32(data_address + 0x40) == 0x55667788 &&
                memory.read32(data_address + 0x44) == 0x01234567 &&
                memory.read64(data_address + 0x48) == 0xfedcba9876543210ULL,
            "MOVSS register load preserves destination bits 127:32");
}

void test_movmsk() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::vector<std::uint8_t> code{
        0x0f, 0x10, 0x07,       // movups xmm0, [rdi]
        0x0f, 0x50, 0xc0,       // movmskps eax, xmm0
        0x66, 0x0f, 0x50, 0xc8, // movmskpd ecx, xmm0
    };
    memory.write(code_address, code);
    memory.write64(data_address, 0x800000007fffffffULL);
    memory.write64(data_address + 8, 0xffffffff00000000ULL);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rax, ~0ULL);
    cpu.set_reg(winemu::Rcx, ~0ULL);
    for (unsigned instruction = 0; instruction < 3; ++instruction) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rax) == 0x0a, "MOVMSKPS extracts all four sign bits");
    require(cpu.reg(winemu::Rcx) == 0x03, "MOVMSKPD extracts both sign bits");

    const std::vector<std::uint8_t> reserved{0x0f, 0x50, 0x07};
    memory.write(code_address, reserved);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "MOVMSK rejects a memory source");
}

void test_pextrw() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    winemu::Cpu cpu(memory);
    // Load a distinctive pattern, extract lanes 0 and 5, and verify zero extension.
    const std::vector<std::uint8_t> code{
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x66, 0x0f, 0xc5, 0xc0, 0x00, // pextrw eax, xmm0, 0
        0x66, 0x0f, 0xc5, 0xc8, 0x05, // pextrw ecx, xmm0, 5
        0xb8, 0xff, 0xff, 0xff, 0xff, // mov eax, 0ffffffffh (clobber before reload)
        0x66, 0x0f, 0xc5, 0xc0, 0x00, // pextrw eax, xmm0, 0 (zero-extension check)
        0xf3, 0x0f, 0x7f, 0x47, 0x20, // movdqu [rdi+20h], xmm0
    };
    memory.write(code_address, code);
    memory.write32(data_address, 0x1234);
    memory.write32(data_address + 4, 0xffff);
    memory.write32(data_address + 8, 0x11110000U);
    memory.write32(data_address + 12, 0);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 6; ++instruction) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rcx) == 0x1111U, "PEXTRW extracts the requested lane");
    require(cpu.reg(winemu::Rax) == 0x1234U, "PEXTRW zero-extends to the full register");

    const std::vector<std::uint8_t> memory_form{0x66, 0x0f, 0xc5, 0x07, 0x00};
    memory.write(code_address, memory_form);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    bool rejected = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected = true;
    }
    require(rejected, "PEXTRW rejects a memory source");
}

void test_packed_float_conversions() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0x0f, 0x5a, 0x07,             // cvtps2pd xmm0, qword ptr [rdi]
        0x66, 0x0f, 0x5a, 0xc8,       // cvtpd2ps xmm1, xmm0
        0xf3, 0x0f, 0x7f, 0x4f, 0x10, // movdqu [rdi+10h], xmm1
    };
    memory.write(code_address, code);
    const auto first = std::bit_cast<std::uint32_t>(1.5f);
    const auto second = std::bit_cast<std::uint32_t>(-2.25f);
    memory.write64(data_address,
                   static_cast<std::uint64_t>(first) | (static_cast<std::uint64_t>(second) << 32));
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.step();
    cpu.step();
    cpu.step();
    require(memory.read32(data_address + 0x10) == first &&
                memory.read32(data_address + 0x14) == second,
            "CVTPS2PD/CVTPD2PS packed lane round trip");
    require(memory.read64(data_address + 0x18) == 0, "CVTPD2PS clears the upper destination lanes");
}

void test_sse_square_roots() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0x0f, 0x10, 0x07,             // movups xmm0, [rdi]
        0x0f, 0x51, 0xc0,             // sqrtps xmm0, xmm0
        0x0f, 0x11, 0x47, 0x40,       // movups [rdi+40h], xmm0
        0x66, 0x0f, 0x10, 0x4f, 0x10, // movupd xmm1, [rdi+10h]
        0x66, 0x0f, 0x51, 0xc9,       // sqrtpd xmm1, xmm1
        0x66, 0x0f, 0x11, 0x4f, 0x50, // movupd [rdi+50h], xmm1
        0x0f, 0x10, 0x17,             // movups xmm2, [rdi]
        0xf3, 0x0f, 0x51, 0x57, 0x20, // sqrtss xmm2, [rdi+20h]
        0x0f, 0x11, 0x57, 0x60,       // movups [rdi+60h], xmm2
        0x66, 0x0f, 0x10, 0x5f, 0x10, // movupd xmm3, [rdi+10h]
        0xf2, 0x0f, 0x51, 0x5f, 0x28, // sqrtsd xmm3, [rdi+28h]
        0x66, 0x0f, 0x11, 0x5f, 0x70, // movupd [rdi+70h], xmm3
    };
    memory.write(code_address, code);
    const auto write_float = [&](std::uint64_t offset, float value) {
        memory.write32(data_address + offset, std::bit_cast<std::uint32_t>(value));
    };
    const auto read_float = [&](std::uint64_t offset) {
        return std::bit_cast<float>(memory.read32(data_address + offset));
    };
    const auto write_double = [&](std::uint64_t offset, double value) {
        memory.write64(data_address + offset, std::bit_cast<std::uint64_t>(value));
    };
    const auto read_double = [&](std::uint64_t offset) {
        return std::bit_cast<double>(memory.read64(data_address + offset));
    };
    write_float(0, 4.0f);
    write_float(4, 9.0f);
    write_float(8, 16.0f);
    write_float(12, -1.0f);
    write_double(0x10, 36.0);
    write_double(0x18, 49.0);
    write_float(0x20, 64.0f);
    write_double(0x28, 81.0);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 12; ++instruction) {
        cpu.step();
    }
    require(read_float(0x40) == 2.0f && read_float(0x44) == 3.0f && read_float(0x48) == 4.0f &&
                std::isnan(read_float(0x4c)),
            "SSE SQRTPS register lanes and masked-invalid result");
    require(read_double(0x50) == 6.0 && read_double(0x58) == 7.0, "SSE2 SQRTPD register lanes");
    require(read_float(0x60) == 8.0f && read_float(0x64) == 9.0f && read_float(0x68) == 16.0f,
            "SSE SQRTSS memory source preserves upper lanes");
    require(read_double(0x70) == 9.0 && read_double(0x78) == 49.0,
            "SSE2 SQRTSD memory source preserves upper lane");
}

void test_packed_logical_operations() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t left[] = {0xff00ff00aa55aa55ULL, 0x0123456789abcdefULL};
    constexpr std::uint64_t right[] = {0x0f0f0f0f33333333ULL, 0xfedcba9876543210ULL};
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        // Memory-source PS forms.
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x0f,
        0x54,
        0x47,
        0x10,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x20,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x0f,
        0x55,
        0x47,
        0x10,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x30,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x0f,
        0x56,
        0x47,
        0x10,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x40,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x0f,
        0x57,
        0x47,
        0x10,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x50,
        // Register-source PD forms.
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0xf3,
        0x0f,
        0x6f,
        0x4f,
        0x10,
        0x66,
        0x0f,
        0x54,
        0xc1,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x60,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x66,
        0x0f,
        0x55,
        0xc1,
        0xf3,
        0x0f,
        0x7f,
        0x47,
        0x70,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x66,
        0x0f,
        0x56,
        0xc1,
        0xf3,
        0x0f,
        0x7f,
        0x87,
        0x80,
        0x00,
        0x00,
        0x00,
        0xf3,
        0x0f,
        0x6f,
        0x07,
        0x66,
        0x0f,
        0x57,
        0xc1,
        0xf3,
        0x0f,
        0x7f,
        0x87,
        0x90,
        0x00,
        0x00,
        0x00,
    };
    memory.write(code_address, code);
    memory.write64(data_address, left[0]);
    memory.write64(data_address + 8, left[1]);
    memory.write64(data_address + 0x10, right[0]);
    memory.write64(data_address + 0x18, right[1]);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    for (unsigned instruction = 0; instruction < 25; ++instruction) {
        cpu.step();
    }

    const auto check = [&](std::uint64_t offset, std::uint64_t low, std::uint64_t high,
                           const char *message) {
        require(memory.read64(data_address + offset) == low &&
                    memory.read64(data_address + offset + 8) == high,
                message);
    };
    check(0x20, left[0] & right[0], left[1] & right[1], "ANDPS memory source");
    check(0x30, ~left[0] & right[0], ~left[1] & right[1], "ANDNPS memory source");
    check(0x40, left[0] | right[0], left[1] | right[1], "ORPS memory source");
    check(0x50, left[0] ^ right[0], left[1] ^ right[1], "XORPS memory source");
    check(0x60, left[0] & right[0], left[1] & right[1], "ANDPD register source");
    check(0x70, ~left[0] & right[0], ~left[1] & right[1], "ANDNPD register source");
    check(0x80, left[0] | right[0], left[1] | right[1], "ORPD register source");
    check(0x90, left[0] ^ right[0], left[1] ^ right[1], "XORPD register source");
}

void test_pshufd() {
    winemu::Memory memory;
    memory.map(0x200000000ULL, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(0x300000000ULL, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0x48, 0xb8, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, // mov rax, imm64
        0x66, 0x48, 0x0f, 0x6e, 0xc0,                               // movq xmm0, rax
        0x48, 0xba, 0xcc, 0xbb, 0xaa, 0x99, 0x00, 0xff, 0xee, 0xdd, // mov rdx, imm64
        0x66, 0x48, 0x0f, 0x6e, 0xca,                               // movq xmm1, rdx
        0x66, 0x0f, 0x6c, 0xc1,                                     // punpcklqdq xmm0, xmm1
        0x66, 0x0f, 0x70, 0xc0, 0x1b,                               // pshufd xmm0, xmm0, 1bh
        0xf3, 0x0f, 0x7f, 0x07,                                     // movdqu [rdi], xmm0
        0x66, 0x0f, 0xd6, 0x47, 0x10,                               // movq [rdi+10h], xmm0
        0xf3, 0x0f, 0x10, 0x47, 0x20,                               // movss xmm0, [rdi+20h]
        0xf3, 0x0f, 0x5a, 0xc0,                                     // cvtss2sd xmm0, xmm0
        0xf2, 0x0f, 0x11, 0x47, 0x28,                               // movsd [rdi+28h], xmm0
        0xf2, 0x0f, 0x5a, 0xc0,                                     // cvtsd2ss xmm0, xmm0
        0xf3, 0x0f, 0x11, 0x47, 0x30,                               // movss [rdi+30h], xmm0
        0xf3, 0x0f, 0x7e, 0x47, 0x38,                               // movq xmm0, [rdi+38h]
        0xf3, 0x0f, 0x7f, 0x47, 0x40,                               // movdqu [rdi+40h], xmm0
        0xc3,
    };
    memory.write(0x200000000ULL, code);
    memory.write64(0x300000ff8ULL, 0xdeadbeef);
    memory.write32(0x300000120ULL, std::bit_cast<std::uint32_t>(1.5f));
    memory.write64(0x300000138ULL, 0x0123456789abcdefULL);
    winemu::Cpu cpu(memory);
    cpu.reset(0x200000000ULL, 0x300000ff8ULL);
    cpu.set_reg(winemu::Rdi, 0x300000100ULL);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(memory.read64(0x300000100ULL) == 0x99aabbccddeeff00ULL, "PSHUFD low lanes");
    require(memory.read64(0x300000108ULL) == 0x1122334455667788ULL, "PSHUFD high lanes");
    require(memory.read64(0x300000110ULL) == 0x99aabbccddeeff00ULL, "MOVQ XMM store");
    require(memory.read64(0x300000128ULL) == std::bit_cast<std::uint64_t>(1.5),
            "CVTSS2SD scalar conversion");
    require(memory.read32(0x300000130ULL) == std::bit_cast<std::uint32_t>(1.5f),
            "CVTSD2SS scalar conversion");
    require(memory.read64(0x300000140ULL) == 0x0123456789abcdefULL,
            "MOVQ XMM memory load low half");
    require(memory.read64(0x300000148ULL) == 0, "MOVQ XMM memory load clears high half");
}

void test_pshufb() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t control_address = data_address + 0x20;
    constexpr std::uint64_t output_address = data_address + 0x40;
    constexpr std::uint64_t extended_output_address = data_address + 0x60;

    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xf3, 0x0f, 0x6f, 0x07,             // movdqu xmm0, [rdi]
        0xf3, 0x0f, 0x6f, 0x0e,             // movdqu xmm1, [rsi]
        0x66, 0x0f, 0x38, 0x00, 0xc1,       // pshufb xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x02,             // movdqu [rdx], xmm0
        0xf3, 0x44, 0x0f, 0x6f, 0x07,       // movdqu xmm8, [rdi]
        0x66, 0x44, 0x0f, 0x38, 0x00, 0x06, // pshufb xmm8, [rsi]
        0xf3, 0x44, 0x0f, 0x7f, 0x42, 0x20, // movdqu [rdx + 20h], xmm8
        0xc3,
    };
    const std::uint8_t input[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    const std::uint8_t control[] = {
        0x0f, 0x0e, 0x0d, 0x0c, 0x8b, 0x0a, 0x19, 0x08,
        0x07, 0x86, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00,
    };
    const std::uint8_t expected[] = {
        0xff, 0xee, 0xdd, 0xcc, 0x00, 0xaa, 0x99, 0x88,
        0x77, 0x00, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
    };
    memory.write(code_address, code);
    memory.write(data_address, input);
    memory.write(control_address, control);
    memory.write64(data_address + 0xff8, 0xdeadbeef);

    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rsi, control_address);
    cpu.set_reg(winemu::Rdx, output_address);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }

    for (std::size_t byte = 0; byte < std::size(expected); ++byte) {
        require(memory.read8(output_address + byte) == expected[byte],
                "PSHUFB register control result");
        require(memory.read8(extended_output_address + byte) == expected[byte],
                "PSHUFB memory control and extended register result");
    }
}

void test_packed_absolute_values() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t output_address = data_address + 0x20;

    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0x66, 0x0f, 0x38, 0x1c, 0x07, // pabsb xmm0, [rdi]
        0xf3, 0x0f, 0x7f, 0x02,       // movdqu [rdx], xmm0
        0x66, 0x0f, 0x38, 0x1d, 0x0f, // pabsw xmm1, [rdi]
        0xf3, 0x0f, 0x7f, 0x4a, 0x10, // movdqu [rdx + 10h], xmm1
        0x66, 0x0f, 0x38, 0x1e, 0x17, // pabsd xmm2, [rdi]
        0xf3, 0x0f, 0x7f, 0x52, 0x20, // movdqu [rdx + 20h], xmm2
        0xc3,
    };
    const std::uint8_t input[] = {
        0x00, 0x01, 0xff, 0x80, 0x7f, 0xfe, 0x00, 0x80,
        0x01, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x80,
    };
    const std::uint8_t expected_bytes[] = {
        0x00, 0x01, 0x01, 0x80, 0x7f, 0x02, 0x00, 0x80,
        0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x80,
    };
    const std::uint8_t expected_words[] = {
        0x00, 0x01, 0x01, 0x7f, 0x81, 0x01, 0x00, 0x80,
        0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x80,
    };
    const std::uint8_t expected_dwords[] = {
        0x00, 0xff, 0x00, 0x7f, 0x81, 0x01, 0xff, 0x7f,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
    };
    memory.write(code_address, code);
    memory.write(data_address, input);
    memory.write64(data_address + 0xff8, 0xdeadbeef);

    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rdx, output_address);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }

    for (std::size_t byte = 0; byte < std::size(input); ++byte) {
        require(memory.read8(output_address + byte) == expected_bytes[byte], "PABSB result");
        require(memory.read8(output_address + 0x10 + byte) == expected_words[byte], "PABSW result");
        require(memory.read8(output_address + 0x20 + byte) == expected_dwords[byte],
                "PABSD result");
    }
}

void test_bit_count_instructions() {
    winemu::Memory memory;
    memory.map(0x200000000ULL, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(0x300000000ULL, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0x48, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x00, // mov rax, 00f0000000000100h
        0xf3, 0x48, 0x0f, 0xb8, 0xc8,                               // popcnt rcx, rax
        0xf3, 0x48, 0x0f, 0xbd, 0xd0,                               // lzcnt rdx, rax
        0xf3, 0x48, 0x0f, 0xbc, 0xd8,                               // tzcnt rbx, rax
        0xc3,
    };
    memory.write(0x200000000ULL, code);
    memory.write64(0x300000ff8ULL, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(0x200000000ULL, 0x300000ff8ULL);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rcx) == 5, "POPCNT result");
    require(cpu.reg(winemu::Rdx) == 8, "LZCNT result");
    require(cpu.reg(winemu::Rbx) == 8, "TZCNT result");

    const std::uint8_t zero_code[] = {
        0x31, 0xc0,                   // xor eax, eax
        0xf3, 0x48, 0x0f, 0xbc, 0xd8, // tzcnt rbx, rax
        0xc3,
    };
    memory.write(0x200000100ULL, zero_code);
    memory.write64(0x300000ff8ULL, 0xdeadbeef);
    cpu.reset(0x200000100ULL, 0x300000ff8ULL);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rbx) == 64, "TZCNT zero operand width");
    require((cpu.flags() & 1) != 0, "TZCNT zero operand carry flag");
    require((cpu.flags() & (1ULL << 6)) == 0, "TZCNT zero operand zero flag");
}

void test_crc32_instruction() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t stack_address = 0x400000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    memory.map(stack_address, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0xf2, 0x0f, 0x38, 0xf0, 0xcc,             // crc32 ecx, ah
        0x66, 0xf2, 0x0f, 0x38, 0xf1, 0x17,       // crc32 edx, word ptr [rdi]
        0xf2, 0x44, 0x0f, 0x38, 0xf1, 0x47, 0x04, // crc32 r8d, dword ptr [rdi + 4]
        0x31, 0xc0,                               // xor eax, eax
        0xf9,                                     // stc
        0xf5,                                     // cmc
        0xf8,                                     // clc
        0xf9,                                     // stc
        0xf2, 0x4c, 0x0f, 0x38, 0xf1, 0x0e,       // crc32 r9, qword ptr [rsi]
        0xf2, 0x44, 0x0f, 0x38, 0xf0, 0xcb,       // crc32 r9d, bl
        0xc3,
    };
    memory.write(code_address, code);
    memory.write16(data_address, 0x1234);
    memory.write32(data_address + 4, 0xdeadbeefU);
    memory.write64(data_address + 0xff8, 0x3837363534333231ULL); // "12345678"
    memory.write64(stack_address + 0xff8, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, stack_address + 0xff8);
    cpu.set_reg(winemu::Rax, 0xab00);
    cpu.set_reg(winemu::Rbx, 0x39); // '9'
    cpu.set_reg(winemu::Rcx, 0xffffffff12345678ULL);
    cpu.set_reg(winemu::Rdx, 0xffffffff89abcdefULL);
    cpu.set_reg(winemu::R8, 0xffffffff0badf00dULL);
    cpu.set_reg(winemu::R9, 0xffffffffffffffffULL);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rsi, data_address + 0xff8);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rcx) == 0xc0912609U, "CRC32 byte register and zero extension");
    require(cpu.reg(winemu::Rdx) == 0x1f22f279U, "CRC32 word memory source");
    require(cpu.reg(winemu::R8) == 0x59e31c6eU, "CRC32 dword memory and REX destination");
    require(cpu.reg(winemu::R9) == 0x1cf96d7cU, "CRC32C standard vector and qword source");
    constexpr std::uint64_t status_flags =
        (1ULL << 0) | (1ULL << 2) | (1ULL << 4) | (1ULL << 6) | (1ULL << 7) | (1ULL << 11);
    require((cpu.flags() & status_flags) == ((1ULL << 0) | (1ULL << 2) | (1ULL << 6)),
            "CRC32 preserves arithmetic flags");

    constexpr std::uint64_t code32_address = 0x10000000;
    constexpr std::uint64_t data32_address = 0x10001000;
    constexpr std::uint64_t stack32_address = 0x10002000;
    winemu::Memory memory32;
    memory32.map(code32_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute,
                 "x86 code");
    memory32.map(data32_address, 0x1000, winemu::Read | winemu::Write, "x86 data");
    memory32.map(stack32_address, 0x1000, winemu::Read | winemu::Write, "x86 stack");
    const std::uint8_t code32[] = {
        0xf2, 0x0f, 0x38, 0xf1, 0x0d, 0x00, 0x10, 0x00, 0x10, // crc32 ecx, dword ptr [10001000h]
        0xc3,
    };
    memory32.write(code32_address, code32);
    memory32.write32(data32_address, 0xdeadbeefU);
    memory32.write32(stack32_address + 0xffc, 0xdeadbeefU);
    winemu::Cpu cpu32(memory32);
    cpu32.reset(code32_address, stack32_address + 0xffc, false);
    cpu32.set_reg(winemu::Rcx, 0x0badf00dU);
    while (cpu32.rip() != 0xdeadbeef) {
        cpu32.step();
    }
    require(cpu32.reg(winemu::Rcx) == 0x59e31c6eU, "CRC32 PE32 absolute memory source");
}

void test_movbe_instruction() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t stack_address = 0x400000000ULL;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    memory.map(stack_address, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0x66, 0x0f, 0x38, 0xf0, 0x0f,       // movbe cx, word ptr [rdi]
        0x0f, 0x38, 0xf0, 0x57, 0x04,       // movbe edx, dword ptr [rdi + 4]
        0x4c, 0x0f, 0x38, 0xf0, 0x06,       // movbe r8, qword ptr [rsi]
        0x66, 0x0f, 0x38, 0xf1, 0x4f, 0x10, // movbe word ptr [rdi + 10h], cx
        0x0f, 0x38, 0xf1, 0x57, 0x14,       // movbe dword ptr [rdi + 14h], edx
        0x4c, 0x0f, 0x38, 0xf1, 0x47, 0x18, // movbe qword ptr [rdi + 18h], r8
        0xc3,
    };
    memory.write(code_address, code);
    memory.write16(data_address, 0x1234);
    memory.write32(data_address + 4, 0x11223344);
    memory.write64(data_address + 0xff8, 0x0102030405060708ULL);
    memory.write64(stack_address + 0xff8, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, stack_address + 0xff8);
    cpu.set_reg(winemu::Rcx, 0xffffffffffff0000ULL);
    cpu.set_reg(winemu::Rdx, 0xffffffffffffffffULL);
    cpu.set_reg(winemu::R8, 0xffffffffffffffffULL);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rsi, data_address + 0xff8);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rcx) == 0xffffffffffff3412ULL,
            "MOVBE word load preserves upper register bits");
    require(cpu.reg(winemu::Rdx) == 0x44332211U, "MOVBE dword load zero extends");
    require(cpu.reg(winemu::R8) == 0x0807060504030201ULL,
            "MOVBE qword boundary load and REX destination");
    require(memory.read16(data_address + 0x10) == 0x1234, "MOVBE word store");
    require(memory.read32(data_address + 0x14) == 0x11223344, "MOVBE dword store");
    require(memory.read64(data_address + 0x18) == 0x0102030405060708ULL, "MOVBE qword store");
    require(cpu.flags() == 2, "MOVBE leaves flags unchanged");

    const std::uint8_t invalid_code[] = {0x0f, 0x38, 0xf0, 0xc1}; // register source is invalid
    memory.write(code_address + 0x100, invalid_code);
    cpu.reset(code_address + 0x100, stack_address + 0xff8);
    bool rejected_register_form = false;
    try {
        cpu.step();
    } catch (const winemu::Error &) {
        rejected_register_form = true;
    }
    require(rejected_register_form, "MOVBE rejects register source encoding");

    constexpr std::uint64_t code32_address = 0x10000000;
    constexpr std::uint64_t data32_address = 0x10001000;
    constexpr std::uint64_t stack32_address = 0x10002000;
    winemu::Memory memory32;
    memory32.map(code32_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute,
                 "x86 code");
    memory32.map(data32_address, 0x1000, winemu::Read | winemu::Write, "x86 data");
    memory32.map(stack32_address, 0x1000, winemu::Read | winemu::Write, "x86 stack");
    const std::uint8_t code32[] = {
        0x0f, 0x38, 0xf0, 0x0d, 0x00, 0x10, 0x00, 0x10, // movbe ecx, [10001000h]
        0x0f, 0x38, 0xf1, 0x0d, 0x04, 0x10, 0x00, 0x10, // movbe [10001004h], ecx
        0xc3,
    };
    memory32.write(code32_address, code32);
    memory32.write32(data32_address, 0xa1b2c3d4U);
    memory32.write32(stack32_address + 0xffc, 0xdeadbeefU);
    winemu::Cpu cpu32(memory32);
    cpu32.reset(code32_address, stack32_address + 0xffc, false);
    while (cpu32.rip() != 0xdeadbeef) {
        cpu32.step();
    }
    require(cpu32.reg(winemu::Rcx) == 0xd4c3b2a1U, "MOVBE PE32 absolute load");
    require(memory32.read32(data32_address + 4) == 0xa1b2c3d4U, "MOVBE PE32 absolute store");
}

void test_extended_ssse3() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t source_address = data_address + 0x20;
    constexpr std::uint64_t output_address = data_address + 0x40;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xf3, 0x0f, 0x6f, 0x07,             // movdqu xmm0, [rdi]
        0xf3, 0x0f, 0x6f, 0x0e,             // movdqu xmm1, [rsi]
        0x66, 0x0f, 0x38, 0x01, 0xc1,       // phaddw xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x02,             // movdqu [rdx], xmm0
        0xf3, 0x0f, 0x6f, 0x07,             // movdqu xmm0, [rdi]
        0x66, 0x0f, 0x3a, 0x0f, 0x06, 0x0c, // palignr xmm0, [rsi], 12
        0xf3, 0x0f, 0x7f, 0x42, 0x20,       // movdqu [rdx + 20h], xmm0
        0xc3,
    };
    const std::uint16_t destination_words[] = {1, 2, 3, 4, 5, 6, 7, 8};
    const std::uint16_t source_words[] = {10, 20, 30, 40, 50, 60, 70, 80};
    const std::uint16_t expected_words[] = {3, 7, 11, 15, 30, 70, 110, 150};
    memory.write(code_address, code);
    for (std::size_t lane = 0; lane < std::size(destination_words); ++lane) {
        memory.write16(data_address + lane * 2, destination_words[lane]);
        memory.write16(source_address + lane * 2, source_words[lane]);
    }
    memory.write64(data_address + 0xff8, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rsi, source_address);
    cpu.set_reg(winemu::Rdx, output_address);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    for (std::size_t lane = 0; lane < std::size(expected_words); ++lane) {
        require(memory.read16(output_address + lane * 2) == expected_words[lane], "PHADDW result");
    }
    for (std::size_t byte = 0; byte < 16; ++byte) {
        const auto expected = byte < 4 ? memory.read8(source_address + byte + 12)
                                       : memory.read8(data_address + byte - 4);
        require(memory.read8(output_address + 0x20 + byte) == expected, "PALIGNR result");
    }

    const auto run_opcode = [&](std::uint8_t opcode) {
        const std::uint8_t operation[] = {
            0xf3, 0x0f, 0x6f, 0x07,         // movdqu xmm0, [rdi]
            0xf3, 0x0f, 0x6f, 0x0e,         // movdqu xmm1, [rsi]
            0x66, 0x0f, 0x38, opcode, 0xc1, // SSSE3 xmm0, xmm1
            0xf3, 0x0f, 0x7f, 0x02,         // movdqu [rdx], xmm0
            0xc3,
        };
        memory.write(code_address, operation);
        memory.write64(data_address + 0xff8, 0xdeadbeef);
        cpu.reset(code_address, data_address + 0xff8);
        cpu.set_reg(winemu::Rdi, data_address);
        cpu.set_reg(winemu::Rsi, source_address);
        cpu.set_reg(winemu::Rdx, output_address);
        while (cpu.rip() != 0xdeadbeef) {
            cpu.step();
        }
    };

    const std::int16_t saturating_left[] = {30000, 10000, -30000, -10000, 1, 2, -3, -4};
    const std::int16_t saturating_right[] = {32767, 1, -32768, -1, 100, 200, -100, -200};
    const std::int16_t saturating_expected[] = {32767, -32768, 3, -7, 32767, -32768, 300, -300};
    for (std::size_t lane = 0; lane < 8; ++lane) {
        memory.write16(data_address + lane * 2, static_cast<std::uint16_t>(saturating_left[lane]));
        memory.write16(source_address + lane * 2,
                       static_cast<std::uint16_t>(saturating_right[lane]));
    }
    run_opcode(0x03); // PHADDSW
    for (std::size_t lane = 0; lane < 8; ++lane) {
        require(static_cast<std::int16_t>(memory.read16(output_address + lane * 2)) ==
                    saturating_expected[lane],
                "PHADDSW saturation result");
    }

    const std::int32_t subtract_left[] = {10, 3, -5, 7};
    const std::int32_t subtract_right[] = {20, 8, 1, -2};
    const std::int32_t subtract_expected[] = {7, -12, 12, 3};
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, static_cast<std::uint32_t>(subtract_left[lane]));
        memory.write32(source_address + lane * 4, static_cast<std::uint32_t>(subtract_right[lane]));
    }
    run_opcode(0x06); // PHSUBD
    for (std::size_t lane = 0; lane < 4; ++lane) {
        require(static_cast<std::int32_t>(memory.read32(output_address + lane * 4)) ==
                    subtract_expected[lane],
                "PHSUBD result");
    }

    const std::uint8_t multiply_add_left[] = {2, 3, 255, 255, 255, 255, 1, 1,
                                              1, 1, 1,   1,   1,   1,   1, 1};
    const std::int8_t multiply_add_right[] = {4, -5, 127, 127, -128, -128, 1, 1,
                                              1, 1,  1,   1,   1,    1,    1, 1};
    const std::int16_t multiply_add_expected[] = {-7, 32767, -32768, 2, 2, 2, 2, 2};
    for (std::size_t byte = 0; byte < 16; ++byte) {
        memory.write8(data_address + byte, multiply_add_left[byte]);
        memory.write8(source_address + byte, static_cast<std::uint8_t>(multiply_add_right[byte]));
    }
    run_opcode(0x04); // PMADDUBSW
    for (std::size_t lane = 0; lane < 8; ++lane) {
        require(static_cast<std::int16_t>(memory.read16(output_address + lane * 2)) ==
                    multiply_add_expected[lane],
                "PMADDUBSW result");
    }

    const std::int32_t sign_left[] = {5, -7, std::numeric_limits<std::int32_t>::min(), 9};
    const std::int32_t sign_control[] = {-1, 0, 1, -2};
    const std::int32_t sign_expected[] = {-5, 0, std::numeric_limits<std::int32_t>::min(), -9};
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, static_cast<std::uint32_t>(sign_left[lane]));
        memory.write32(source_address + lane * 4, static_cast<std::uint32_t>(sign_control[lane]));
    }
    run_opcode(0x0a); // PSIGND
    for (std::size_t lane = 0; lane < 4; ++lane) {
        require(static_cast<std::int32_t>(memory.read32(output_address + lane * 4)) ==
                    sign_expected[lane],
                "PSIGND result");
    }

    const std::int16_t rounded_left[] = {0x4000, -0x4000, 0x7fff, -0x8000, 0, 0, 0, 0};
    const std::int16_t rounded_right[] = {0x4000, 0x4000, 0x7fff, -0x8000, 0, 0, 0, 0};
    const std::int16_t rounded_expected[] = {0x2000, -0x2000, 0x7ffe, -0x8000, 0, 0, 0, 0};
    for (std::size_t lane = 0; lane < 8; ++lane) {
        memory.write16(data_address + lane * 2, static_cast<std::uint16_t>(rounded_left[lane]));
        memory.write16(source_address + lane * 2, static_cast<std::uint16_t>(rounded_right[lane]));
    }
    run_opcode(0x0b); // PMULHRSW
    for (std::size_t lane = 0; lane < 8; ++lane) {
        require(static_cast<std::int16_t>(memory.read16(output_address + lane * 2)) ==
                    rounded_expected[lane],
                "PMULHRSW result");
    }

    const std::int8_t minimum_left[] = {5,  -2, 100, -128, 7,  8,  -9, 10,
                                        11, 12, 13,  14,   -1, -2, -3, -4};
    const std::int8_t minimum_right[] = {4,  3,  101, 127, -7, 9,  -10, 9,
                                         12, 11, 14,  13,  0,  -3, -2,  -5};
    for (std::size_t lane = 0; lane < 16; ++lane) {
        memory.write8(data_address + lane, static_cast<std::uint8_t>(minimum_left[lane]));
        memory.write8(source_address + lane, static_cast<std::uint8_t>(minimum_right[lane]));
    }
    run_opcode(0x38); // PMINSB
    for (std::size_t lane = 0; lane < 16; ++lane) {
        require(static_cast<std::int8_t>(memory.read8(output_address + lane)) ==
                    std::min(minimum_left[lane], minimum_right[lane]),
                "PMINSB result");
    }

    const std::uint32_t maximum_left[] = {1, 0xffffffffU, 20, 40};
    const std::uint32_t maximum_right[] = {2, 3, 30, 10};
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, maximum_left[lane]);
        memory.write32(source_address + lane * 4, maximum_right[lane]);
    }
    run_opcode(0x3f); // PMAXUD
    for (std::size_t lane = 0; lane < 4; ++lane) {
        require(memory.read32(output_address + lane * 4) ==
                    std::max(maximum_left[lane], maximum_right[lane]),
                "PMAXUD result");
    }

    const std::int32_t product_left[] = {2, -3, 0x40000000, -7};
    const std::int32_t product_right[] = {4, 5, 4, -9};
    const std::uint32_t product_expected[] = {8, static_cast<std::uint32_t>(-15), 0, 63};
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, static_cast<std::uint32_t>(product_left[lane]));
        memory.write32(source_address + lane * 4, static_cast<std::uint32_t>(product_right[lane]));
    }
    run_opcode(0x40); // PMULLD
    for (std::size_t lane = 0; lane < 4; ++lane) {
        require(memory.read32(output_address + lane * 4) == product_expected[lane],
                "PMULLD low product");
    }

    const std::int32_t pack_left[] = {-1, 0, 65535, 70000};
    const std::int32_t pack_right[] = {1, 32768, -500, 90000};
    const std::uint16_t pack_expected[] = {0, 0, 65535, 65535, 1, 32768, 0, 65535};
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, static_cast<std::uint32_t>(pack_left[lane]));
        memory.write32(source_address + lane * 4, static_cast<std::uint32_t>(pack_right[lane]));
    }
    run_opcode(0x2b); // PACKUSDW
    for (std::size_t lane = 0; lane < 8; ++lane) {
        require(memory.read16(output_address + lane * 2) == pack_expected[lane],
                "PACKUSDW saturation result");
    }

    memory.write64(data_address, 0x0f);
    memory.write64(data_address + 8, 0);
    memory.write64(source_address, 0xf0);
    memory.write64(source_address + 8, 0);
    run_opcode(0x17); // PTEST
    require((cpu.flags() & (1ULL << 6)) != 0, "PTEST zero intersection flag");
    require((cpu.flags() & 1) == 0, "PTEST masked-source carry flag");
}

void test_sse3_float_operations() {
    constexpr std::uint64_t code_address = 0x200000000ULL;
    constexpr std::uint64_t data_address = 0x300000000ULL;
    constexpr std::uint64_t source_address = data_address + 0x20;
    constexpr std::uint64_t output_address = data_address + 0x40;
    winemu::Memory memory;
    memory.map(code_address, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(data_address, 0x1000, winemu::Read | winemu::Write, "data");
    const std::uint8_t code[] = {
        0xf3, 0x0f, 0x6f, 0x07,       // movdqu xmm0, [rdi]
        0xf3, 0x0f, 0x6f, 0x0e,       // movdqu xmm1, [rsi]
        0xf2, 0x0f, 0x7c, 0xc1,       // haddps xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x02,       // movdqu [rdx], xmm0
        0xf3, 0x0f, 0x12, 0xc1,       // movsldup xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x42, 0x20, // movdqu [rdx + 20h], xmm0
        0xf3, 0x0f, 0x6f, 0x07,       // movdqu xmm0, [rdi]
        0xf2, 0x0f, 0xd0, 0xc1,       // addsubps xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x42, 0x40, // movdqu [rdx + 40h], xmm0
        0xc3,
    };
    const float destination[] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float source[] = {10.0f, 20.0f, 30.0f, 40.0f};
    const float horizontal_expected[] = {3.0f, 7.0f, 30.0f, 70.0f};
    const float duplicate_expected[] = {10.0f, 10.0f, 30.0f, 30.0f};
    const float add_subtract_expected[] = {-9.0f, 22.0f, -27.0f, 44.0f};
    memory.write(code_address, code);
    for (std::size_t lane = 0; lane < 4; ++lane) {
        memory.write32(data_address + lane * 4, std::bit_cast<std::uint32_t>(destination[lane]));
        memory.write32(source_address + lane * 4, std::bit_cast<std::uint32_t>(source[lane]));
    }
    memory.write64(data_address + 0xff8, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(code_address, data_address + 0xff8);
    cpu.set_reg(winemu::Rdi, data_address);
    cpu.set_reg(winemu::Rsi, source_address);
    cpu.set_reg(winemu::Rdx, output_address);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    for (std::size_t lane = 0; lane < 4; ++lane) {
        require(std::bit_cast<float>(memory.read32(output_address + lane * 4)) ==
                    horizontal_expected[lane],
                "HADDPS result");
        require(std::bit_cast<float>(memory.read32(output_address + 0x20 + lane * 4)) ==
                    duplicate_expected[lane],
                "MOVSLDUP result");
        require(std::bit_cast<float>(memory.read32(output_address + 0x40 + lane * 4)) ==
                    add_subtract_expected[lane],
                "ADDSUBPS result");
    }
}

void test_sign_extend_accumulator() {
    winemu::Memory memory;
    memory.map(0x200000000ULL, 0x1000, winemu::Read | winemu::Write | winemu::Execute, "code");
    memory.map(0x300000000ULL, 0x1000, winemu::Read | winemu::Write, "stack");
    const std::uint8_t code[] = {
        0x48, 0xb8, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // mov rax, -2
        0x48, 0x99,                                                 // cqo
        0xc3,
    };
    memory.write(0x200000000ULL, code);
    memory.write64(0x300000ff8ULL, 0xdeadbeef);
    winemu::Cpu cpu(memory);
    cpu.reset(0x200000000ULL, 0x300000ff8ULL);
    while (cpu.rip() != 0xdeadbeef) {
        cpu.step();
    }
    require(cpu.reg(winemu::Rdx) == UINT64_MAX, "CQO sign extension");
}

} // namespace winemu::tests
