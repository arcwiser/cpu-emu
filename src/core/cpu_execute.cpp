#include "winemu/cpu.hpp"

#include "winemu/error.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <iomanip>
#include <limits>
#include <numbers>
#include <sstream>

#include <intrin.h>

namespace winemu {

namespace {

constexpr std::uint64_t flag_cf = 1ULL << 0;
constexpr std::uint64_t flag_pf = 1ULL << 2;
constexpr std::uint64_t flag_af = 1ULL << 4;
constexpr std::uint64_t flag_zf = 1ULL << 6;
constexpr std::uint64_t flag_sf = 1ULL << 7;
constexpr std::uint64_t flag_df = 1ULL << 10;
constexpr std::uint64_t flag_of = 1ULL << 11;

std::string unknown_instruction(std::uint64_t address, std::uint8_t opcode) {
    std::ostringstream stream;
    stream << "unsupported instruction 0x" << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<unsigned>(opcode) << " at 0x" << address;
    return stream.str();
}

std::uint64_t divide_unsigned_128(std::uint64_t high, std::uint64_t low, std::uint64_t divisor,
                                  std::uint64_t &remainder) {
    if (divisor == 0) {
        throw Error("guest integer divide by zero");
    }
    if (high >= divisor) {
        throw Error("guest integer divide overflow");
    }
    std::uint64_t quotient = 0;
    remainder = high;
    for (int bit = 63; bit >= 0; --bit) {
        const bool carry = (remainder >> 63) != 0;
        remainder = (remainder << 1) | ((low >> bit) & 1);
        if (carry || remainder >= divisor) {
            remainder -= divisor;
            quotient |= 1ULL << bit;
        }
    }
    return quotient;
}

std::uint32_t crc32c(std::uint32_t accumulator, std::uint64_t value, unsigned width) {
    constexpr std::uint32_t reflected_polynomial = 0x82f63b78U;
    for (unsigned byte = 0; byte < width / 8; ++byte) {
        accumulator ^= static_cast<std::uint8_t>(value);
        value >>= 8;
        for (unsigned bit = 0; bit < 8; ++bit) {
            const auto mask = 0U - (accumulator & 1U);
            accumulator = (accumulator >> 1) ^ (reflected_polynomial & mask);
        }
    }
    return accumulator;
}

} // namespace

void Cpu::step() {
    const auto instruction_address = rip_;
    history_[history_cursor_] = instruction_address;
    history_cursor_ = (history_cursor_ + 1) % history_capacity;
    ++instructions_;
    bool operand16 = false;
    std::uint8_t repeat_prefix = 0;
    std::uint8_t rex = 0;
    segment_base_ = 0;
    address32_ = !long_mode_;
    auto opcode = fetch8();
    while (opcode == 0x66 || opcode == 0x64 || opcode == 0x65 || opcode == 0xf0 || opcode == 0xf2 ||
           opcode == 0xf3 || opcode == 0x67 || opcode == 0x2e || opcode == 0x36 || opcode == 0x3e ||
           opcode == 0x26 || (long_mode_ && opcode >= 0x40 && opcode <= 0x4f)) {
        if (opcode == 0x66) {
            operand16 = true;
        } else if (opcode == 0x64) {
            segment_base_ = fs_base_;
        } else if (opcode == 0x65) {
            segment_base_ = gs_base_;
        } else if (opcode == 0xf0) {
            static_cast<void>(0);
        } else if (opcode == 0xf2 || opcode == 0xf3) {
            repeat_prefix = opcode;
        } else if (opcode == 0x67) {
            address32_ = !address32_;
        } else if (opcode >= 0x40 && opcode <= 0x4f) {
            rex = opcode;
        }
        // 0x2e/0x36/0x3e/0x26 are segment overrides, which are no-ops in 64-bit code.
        opcode = fetch8();
    }
    const unsigned width = long_mode_ && (rex & 8) != 0 ? 64 : (operand16 ? 16 : 32);
    const auto x87_push = [&](long double value) {
        if (x87_depth_ == x87_.size()) {
            throw Error("x87 stack overflow");
        }
        for (std::size_t index = x87_depth_; index != 0; --index) {
            x87_[index] = x87_[index - 1];
        }
        x87_[0] = value;
        ++x87_depth_;
        x87_top_ = static_cast<std::uint8_t>((x87_top_ - 1) & 7);
    };
    const auto x87_pop = [&] {
        if (x87_depth_ == 0) {
            throw Error("x87 stack underflow");
        }
        for (std::size_t index = 1; index < x87_depth_; ++index) {
            x87_[index - 1] = x87_[index];
        }
        --x87_depth_;
        x87_top_ = static_cast<std::uint8_t>((x87_top_ + 1) & 7);
    };
    const auto x87_compare = [&](long double left, long double right) {
        constexpr std::uint16_t condition_mask = 0x4700;
        constexpr std::uint16_t c0 = 0x0100;
        constexpr std::uint16_t c2 = 0x0400;
        constexpr std::uint16_t c3 = 0x4000;
        x87_status_ &= ~condition_mask;
        if (std::isnan(left) || std::isnan(right)) {
            x87_status_ |= c0 | c2 | c3;
        } else if (left < right) {
            x87_status_ |= c0;
        } else if (left == right) {
            x87_status_ |= c3;
        }
    };
    const auto x87_compare_flags = [&](long double left, long double right) {
        flags_ &= ~(flag_of | flag_sf | flag_zf | flag_af | flag_pf | flag_cf);
        if (std::isnan(left) || std::isnan(right)) {
            flags_ |= flag_zf | flag_pf | flag_cf;
        } else if (left < right) {
            flags_ |= flag_cf;
        } else if (left == right) {
            flags_ |= flag_zf;
        }
    };
    const auto x87_round = [&](long double value) {
        switch ((x87_control_ >> 10) & 3) {
        case 1:
            return std::floor(value);
        case 2:
            return std::ceil(value);
        case 3:
            return std::trunc(value);
        default:
            return std::nearbyint(value);
        }
    };

    if (opcode >= 0xb0 && opcode <= 0xb7) {
        const auto raw = static_cast<std::uint8_t>(opcode - 0xb0);
        const auto immediate = fetch8();
        if (rex == 0 && raw >= 4) {
            const auto destination = static_cast<std::uint8_t>(raw - 4);
            registers_[destination] = (registers_[destination] & ~0xff00ULL) |
                                      (static_cast<std::uint64_t>(immediate) << 8);
        } else {
            const auto destination = static_cast<std::uint8_t>(raw + ((rex & 1) ? 8 : 0));
            write_register(destination, 8, immediate);
        }
        return;
    }
    if (opcode >= 0xb8 && opcode <= 0xbf) {
        const auto destination = static_cast<std::uint8_t>((opcode - 0xb8) + ((rex & 1) ? 8 : 0));
        const auto immediate = width == 64 ? fetch64() : (width == 16 ? fetch16() : fetch32());
        write_register(destination, width, immediate);
        return;
    }
    if (opcode >= 0x50 && opcode <= 0x57) {
        const auto source = static_cast<std::uint8_t>((opcode - 0x50) + ((rex & 1) ? 8 : 0));
        push64(registers_[source]);
        return;
    }
    if (opcode >= 0x90 && opcode <= 0x97) {
        const auto source = static_cast<std::uint8_t>((opcode - 0x90) + ((rex & 1) ? 8 : 0));
        if (source != Rax) {
            const auto accumulator = read_register(Rax, width);
            const auto other = read_register(source, width);
            write_register(Rax, width, other);
            write_register(source, width, accumulator);
        }
        return;
    }
    if (opcode >= 0x58 && opcode <= 0x5f) {
        const auto destination = static_cast<std::uint8_t>((opcode - 0x58) + ((rex & 1) ? 8 : 0));
        registers_[destination] = pop64();
        return;
    }
    if (!long_mode_ && opcode >= 0x40 && opcode <= 0x4f) {
        const auto destination = static_cast<std::uint8_t>(opcode & 7);
        const auto old = read_register(destination, width);
        const bool decrement = opcode >= 0x48;
        const auto result = decrement ? old - 1 : old + 1;
        const auto carry = flags_ & flag_cf;
        write_register(destination, width, result);
        if (decrement) {
            set_sub_flags(old, 1, result, width);
        } else {
            set_add_flags(old, 1, result, width);
        }
        flags_ = (flags_ & ~flag_cf) | carry;
        return;
    }
    if (opcode >= 0x70 && opcode <= 0x7f) {
        const auto displacement = static_cast<std::int8_t>(fetch8());
        if (condition(opcode & 0xf)) {
            rip_ += displacement;
        }
        return;
    }

    auto binary_rm_reg = [&](auto operation, auto flags, unsigned operation_width = 0U) {
        const auto decoded = decode_rm(rex);
        const auto actual_width = operation_width == 0 ? width : operation_width;
        const auto left = read_operand(decoded.rm, actual_width);
        const auto right = read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
        const auto result = operation(left, right);
        write_operand(decoded.rm, actual_width, result);
        flags(left, right, result, actual_width);
    };
    auto binary_reg_rm = [&](auto operation, auto flags, unsigned operation_width = 0U) {
        const auto decoded = decode_rm(rex);
        const auto actual_width = operation_width == 0 ? width : operation_width;
        const auto left = read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
        const auto right = read_operand(decoded.rm, actual_width);
        const auto result = operation(left, right);
        write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte, result);
        flags(left, right, result, actual_width);
    };
    auto add = [](std::uint64_t left, std::uint64_t right) { return left + right; };
    auto sub = [](std::uint64_t left, std::uint64_t right) { return left - right; };
    auto bit_and = [](std::uint64_t left, std::uint64_t right) { return left & right; };
    auto bit_or = [](std::uint64_t left, std::uint64_t right) { return left | right; };
    auto bit_xor = [](std::uint64_t left, std::uint64_t right) { return left ^ right; };
    auto add_flags = [&](auto left, auto right, auto result, auto bits) {
        set_add_flags(left, right, result, bits);
    };
    auto sub_flags = [&](auto left, auto right, auto result, auto bits) {
        set_sub_flags(left, right, result, bits);
    };
    auto logic_flags = [&](auto, auto, auto result, auto bits) { set_logic_flags(result, bits); };

    switch (opcode) {
    case 0x00:
        binary_rm_reg(add, add_flags, 8);
        return;
    case 0x01:
        binary_rm_reg(add, add_flags);
        return;
    case 0x02:
        binary_reg_rm(add, add_flags, 8);
        return;
    case 0x03:
        binary_reg_rm(add, add_flags);
        return;
    case 0x08:
        binary_rm_reg(bit_or, logic_flags, 8);
        return;
    case 0x09:
        binary_rm_reg(bit_or, logic_flags);
        return;
    case 0x0a:
        binary_reg_rm(bit_or, logic_flags, 8);
        return;
    case 0x0b:
        binary_reg_rm(bit_or, logic_flags);
        return;
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = (opcode == 0x10 || opcode == 0x12) ? 8U : width;
        const bool destination_is_register = opcode == 0x12 || opcode == 0x13;
        const auto left = destination_is_register ? read_encoded_register(decoded.reg, actual_width,
                                                                          decoded.reg_high_byte)
                                                  : read_operand(decoded.rm, actual_width);
        const auto right =
            destination_is_register
                ? read_operand(decoded.rm, actual_width)
                : read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
        const auto carry = (flags_ & flag_cf) != 0 ? 1ULL : 0ULL;
        const auto result = left + right + carry;
        if (destination_is_register) {
            write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte, result);
        } else {
            write_operand(decoded.rm, actual_width, result);
        }
        set_add_flags(left, right, result, actual_width);
        const auto mask = mask_for(actual_width);
        if (carry != 0 && (right & mask) == mask) {
            flags_ |= flag_cf;
        }
        return;
    }
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x1b: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = (opcode == 0x18 || opcode == 0x1a) ? 8U : width;
        const bool destination_is_register = opcode == 0x1a || opcode == 0x1b;
        const auto left = destination_is_register ? read_encoded_register(decoded.reg, actual_width,
                                                                          decoded.reg_high_byte)
                                                  : read_operand(decoded.rm, actual_width);
        const auto right =
            destination_is_register
                ? read_operand(decoded.rm, actual_width)
                : read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
        const auto borrow = (flags_ & flag_cf) != 0 ? 1ULL : 0ULL;
        const auto result = left - right - borrow;
        if (destination_is_register) {
            write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte, result);
        } else {
            write_operand(decoded.rm, actual_width, result);
        }
        set_sub_flags(left, right, result, actual_width);
        if (left < right || (borrow != 0 && left == right)) {
            flags_ |= flag_cf;
        }
        return;
    }
    case 0x20:
        binary_rm_reg(bit_and, logic_flags, 8);
        return;
    case 0x21:
        binary_rm_reg(bit_and, logic_flags);
        return;
    case 0x22:
        binary_reg_rm(bit_and, logic_flags, 8);
        return;
    case 0x23:
        binary_reg_rm(bit_and, logic_flags);
        return;
    case 0x28:
        binary_rm_reg(sub, sub_flags, 8);
        return;
    case 0x29:
        binary_rm_reg(sub, sub_flags);
        return;
    case 0x2a:
        binary_reg_rm(sub, sub_flags, 8);
        return;
    case 0x2b:
        binary_reg_rm(sub, sub_flags);
        return;
    case 0x31:
        binary_rm_reg(bit_xor, logic_flags);
        return;
    case 0x33:
        binary_reg_rm(bit_xor, logic_flags);
        return;
    case 0x30:
        binary_rm_reg(bit_xor, logic_flags, 8);
        return;
    case 0x32:
        binary_reg_rm(bit_xor, logic_flags, 8);
        return;
    case 0x39: {
        const auto decoded = decode_rm(rex);
        const auto left = read_operand(decoded.rm, width);
        const auto right = read_register(decoded.reg, width);
        set_sub_flags(left, right, left - right, width);
        return;
    }
    case 0x38: {
        const auto decoded = decode_rm(rex);
        const auto left = read_operand(decoded.rm, 8);
        const auto right = read_encoded_register(decoded.reg, 8, decoded.reg_high_byte);
        set_sub_flags(left, right, left - right, 8);
        return;
    }
    case 0x3a: {
        const auto decoded = decode_rm(rex);
        const auto left = read_encoded_register(decoded.reg, 8, decoded.reg_high_byte);
        const auto right = read_operand(decoded.rm, 8);
        set_sub_flags(left, right, left - right, 8);
        return;
    }
    case 0x3b: {
        const auto decoded = decode_rm(rex);
        const auto left = read_register(decoded.reg, width);
        const auto right = read_operand(decoded.rm, width);
        set_sub_flags(left, right, left - right, width);
        return;
    }
    case 0x63: {
        const auto decoded = decode_rm(rex);
        const auto value = static_cast<std::int32_t>(read_operand(decoded.rm, 32));
        write_register(decoded.reg, width == 64 ? 64 : 32, static_cast<std::uint64_t>(value));
        return;
    }
    case 0x68:
        push64(static_cast<std::uint64_t>(
            static_cast<std::int64_t>(static_cast<std::int32_t>(fetch32()))));
        return;
    case 0x6a:
        push64(static_cast<std::uint64_t>(
            static_cast<std::int64_t>(static_cast<std::int8_t>(fetch8()))));
        return;
    case 0x69:
    case 0x6b: {
        const auto decoded = decode_rm(rex, opcode == 0x69 ? (operand16 ? 2U : 4U) : 1U);
        const auto left = sign_extend(read_operand(decoded.rm, width), width);
        const auto immediate = opcode == 0x69 ? static_cast<std::int32_t>(fetch32())
                                              : static_cast<std::int8_t>(fetch8());
        const auto result = static_cast<std::uint64_t>(left * immediate);
        write_register(decoded.reg, width, result);
        return;
    }
    case 0x80:
    case 0x81:
    case 0x83: {
        const auto decoded = decode_rm(rex, opcode == 0x80   ? 1U
                                            : opcode == 0x83 ? 1U
                                                             : (operand16 ? 2U : 4U));
        const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
        const auto actual_width = opcode == 0x80 ? 8U : width;
        const auto left = read_operand(decoded.rm, actual_width);
        const auto immediate =
            opcode == 0x80 ? static_cast<std::uint64_t>(fetch8())
                           : (opcode == 0x83 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                   static_cast<std::int8_t>(fetch8())))
                                             : static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                   static_cast<std::int32_t>(fetch32()))));
        std::uint64_t result = 0;
        switch (group) {
        case 0:
            result = left + immediate;
            write_operand(decoded.rm, actual_width, result);
            set_add_flags(left, immediate, result, actual_width);
            return;
        case 1:
            result = left | immediate;
            write_operand(decoded.rm, actual_width, result);
            set_logic_flags(result, actual_width);
            return;
        case 2: {
            const auto carry = (flags_ & flag_cf) != 0 ? 1ULL : 0ULL;
            result = left + immediate + carry;
            write_operand(decoded.rm, actual_width, result);
            set_add_flags(left, immediate, result, actual_width);
            if (carry != 0 && (immediate & mask_for(actual_width)) == mask_for(actual_width)) {
                flags_ |= flag_cf;
            }
            return;
        }
        case 3: {
            const auto borrow = (flags_ & flag_cf) != 0 ? 1ULL : 0ULL;
            result = left - immediate - borrow;
            write_operand(decoded.rm, actual_width, result);
            set_sub_flags(left, immediate, result, actual_width);
            const auto masked_left = left & mask_for(actual_width);
            const auto masked_immediate = immediate & mask_for(actual_width);
            if (masked_left < masked_immediate ||
                (borrow != 0 && masked_left == masked_immediate)) {
                flags_ |= flag_cf;
            }
            return;
        }
        case 4:
            result = left & immediate;
            write_operand(decoded.rm, actual_width, result);
            set_logic_flags(result, actual_width);
            return;
        case 5:
            result = left - immediate;
            write_operand(decoded.rm, actual_width, result);
            set_sub_flags(left, immediate, result, actual_width);
            return;
        case 6:
            result = left ^ immediate;
            write_operand(decoded.rm, actual_width, result);
            set_logic_flags(result, actual_width);
            return;
        case 7:
            set_sub_flags(left, immediate, left - immediate, actual_width);
            return;
        default:
            throw Error("unsupported immediate arithmetic group");
        }
    }
    case 0x84:
    case 0x85: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = opcode == 0x84 ? 8U : width;
        set_logic_flags(read_operand(decoded.rm, actual_width) &
                            read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte),
                        actual_width);
        return;
    }
    case 0x86:
    case 0x87: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = opcode == 0x86 ? 8U : width;
        const auto left = read_operand(decoded.rm, actual_width);
        const auto right = read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
        write_operand(decoded.rm, actual_width, right);
        write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte, left);
        return;
    }
    case 0x88:
    case 0x89: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = opcode == 0x88 ? 8U : width;
        write_operand(decoded.rm, actual_width,
                      read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte));
        return;
    }
    case 0x8a:
    case 0x8b: {
        const auto decoded = decode_rm(rex);
        const auto actual_width = opcode == 0x8a ? 8U : width;
        write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte,
                               read_operand(decoded.rm, actual_width));
        return;
    }
    case 0x8c: {
        const auto decoded = decode_rm(rex);
        if (decoded.reg >= segment_selectors_.size()) {
            throw Error("invalid MOV from segment register encoding");
        }
        // Memory destinations are always words. Register destinations use the effective operand
        // size and therefore zero-extend selectors for the 32- and 64-bit forms.
        write_operand(decoded.rm, decoded.rm.is_register ? width : 16U,
                      segment_selectors_[decoded.reg]);
        return;
    }
    case 0x8d: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register) {
            throw Error("invalid LEA register operand");
        }
        write_register(decoded.reg, width, decoded.rm.address);
        return;
    }
    case 0x8f: {
        const auto pop_width = operand16 ? 16U : (long_mode_ ? 64U : 32U);
        const auto pop_size = pop_width / 8;
        const auto decoded = decode_rm(rex, 0, pop_size);
        if ((decoded.reg & 7) != 0) {
            throw Error("invalid POP instruction group");
        }
        std::uint64_t value = 0;
        if (pop_width == 16) {
            value = memory_.read16(registers_[Rsp]);
            registers_[Rsp] = (registers_[Rsp] + 2) & (long_mode_ ? UINT64_MAX : UINT32_MAX);
        } else {
            value = pop64();
        }
        write_operand(decoded.rm, pop_width, value);
        return;
    }
    case 0x98:
        if (width == 64) {
            registers_[Rax] = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int32_t>(registers_[Rax])));
        } else if (width == 32) {
            write_register(Rax, 32,
                           static_cast<std::uint32_t>(static_cast<std::int32_t>(
                               static_cast<std::int16_t>(registers_[Rax]))));
        }
        return;
    case 0x9b:
        // WAIT/FWAIT only checks for pending unmasked x87 exceptions. CPUEmu executes x87
        // operations synchronously and does not retain a deferred exception state.
        return;
    case 0x9c:
        if (width == 16) {
            registers_[Rsp] = (registers_[Rsp] - 2) & (long_mode_ ? UINT64_MAX : UINT32_MAX);
            memory_.write16(registers_[Rsp], static_cast<std::uint16_t>(flags_));
        } else {
            push64(flags_);
        }
        return;
    case 0x9d:
        if (width == 16) {
            flags_ = (flags_ & ~0xffffULL) | memory_.read16(registers_[Rsp]) | 2;
            registers_[Rsp] = (registers_[Rsp] + 2) & (long_mode_ ? UINT64_MAX : UINT32_MAX);
        } else {
            flags_ = pop64() | 2;
        }
        return;
    case 0x9e: { // SAHF
        const auto ah = static_cast<std::uint8_t>(registers_[Rax] >> 8);
        flags_ &= ~(flag_sf | flag_zf | flag_af | flag_pf | flag_cf);
        flags_ |= (ah & 0x80 ? flag_sf : 0) | (ah & 0x40 ? flag_zf : 0) |
                  (ah & 0x10 ? flag_af : 0) | (ah & 0x04 ? flag_pf : 0) | (ah & 0x01 ? flag_cf : 0);
        return;
    }
    case 0x9f: { // LAHF
        const auto ah = static_cast<std::uint8_t>(
            ((flags_ & flag_sf) ? 0x80 : 0) | ((flags_ & flag_zf) ? 0x40 : 0) |
            ((flags_ & flag_af) ? 0x10 : 0) | ((flags_ & flag_pf) ? 0x04 : 0) | 0x02 |
            ((flags_ & flag_cf) ? 0x01 : 0));
        registers_[Rax] = (registers_[Rax] & ~0xff00ULL) | (static_cast<std::uint64_t>(ah) << 8);
        return;
    }
    case 0xd8: {
        const auto decoded = decode_rm(rex);
        if (x87_depth_ == 0) {
            throw Error("x87 stack underflow");
        }
        const auto operation = decoded.reg & 7;
        if (decoded.rm.is_register) {
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if (target >= x87_depth_) {
                throw Error("x87 stack underflow");
            }
            const auto operand = x87_[target];
            if (operation == 0) { // FADD ST(0), ST(i)
                x87_[0] += operand;
            } else if (operation == 1) { // FMUL ST(0), ST(i)
                x87_[0] *= operand;
            } else if (operation == 2 || operation == 3) { // FCOM/FCOMP ST(i)
                x87_compare(x87_[0], operand);
                if (operation == 3) {
                    x87_pop();
                }
            } else if (operation == 4) { // FSUB ST(0), ST(i)
                x87_[0] -= operand;
            } else if (operation == 5) { // FSUBR ST(0), ST(i)
                x87_[0] = operand - x87_[0];
            } else if (operation == 6) { // FDIV ST(0), ST(i)
                x87_[0] /= operand;
            } else { // FDIVR ST(0), ST(i)
                x87_[0] = operand / x87_[0];
            }
            return;
        }
        const auto operand =
            static_cast<long double>(std::bit_cast<float>(memory_.read32(decoded.rm.address)));
        switch (operation) {
        case 0:
            x87_[0] += operand;
            return;
        case 1:
            x87_[0] *= operand;
            return;
        case 2:
        case 3:
            x87_compare(x87_[0], operand);
            if (operation == 3) {
                x87_pop();
            }
            return;
        case 4:
            x87_[0] -= operand;
            return;
        case 5:
            x87_[0] = operand - x87_[0];
            return;
        case 6:
            x87_[0] /= operand;
            return;
        case 7:
            x87_[0] = operand / x87_[0];
            return;
        }
        throw Error("invalid x87 D8 operation");
    }
    case 0xd9: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register) {
            if ((decoded.reg & 7) == 4 && decoded.rm.register_index <= Rcx) {
                if (x87_depth_ == 0) {
                    throw Error("x87 stack underflow");
                }
                if (decoded.rm.register_index == Rax) { // FCHS
                    x87_[0] = -x87_[0];
                } else { // FABS
                    x87_[0] = std::abs(x87_[0]);
                }
                return;
            }
            if ((decoded.reg & 7) == 0 && decoded.rm.register_index < x87_depth_) { // FLD ST(i)
                x87_push(x87_[decoded.rm.register_index]);
                return;
            }
            if ((decoded.reg & 7) == 1 && decoded.rm.register_index < x87_depth_) { // FXCH ST(i)
                std::swap(x87_[0], x87_[decoded.rm.register_index]);
                return;
            }
            if ((decoded.reg & 7) == 5) {
                switch (decoded.rm.register_index) {
                case Rax: // FLD1
                    x87_push(1.0L);
                    return;
                case Rcx: // FLDL2T
                    x87_push(std::numbers::log2e_v<long double> *
                             std::numbers::ln10_v<long double>);
                    return;
                case Rdx: // FLDL2E
                    x87_push(std::numbers::log2e_v<long double>);
                    return;
                case Rbx: // FLDPI
                    x87_push(std::numbers::pi_v<long double>);
                    return;
                case Rsp: // FLDLG2
                    x87_push(std::numbers::ln2_v<long double> / std::numbers::ln10_v<long double>);
                    return;
                case Rbp: // FLDLN2
                    x87_push(std::numbers::ln2_v<long double>);
                    return;
                case Rsi: // FLDZ
                    x87_push(0.0L);
                    return;
                default:
                    break;
                }
            }
            if ((decoded.reg & 7) == 7 && decoded.rm.register_index == Rdi && x87_depth_ != 0) {
                x87_[0] = std::cos(x87_[0]); // FCOS
                return;
            }
            if ((decoded.reg & 7) == 7 && decoded.rm.register_index == Rsi && x87_depth_ != 0) {
                x87_[0] = std::sin(x87_[0]); // FSIN
                return;
            }
            if ((decoded.reg & 7) == 7 && decoded.rm.register_index == Rdx) { // FSQRT
                if (x87_depth_ == 0) {
                    throw Error("x87 stack underflow");
                }
                x87_[0] = std::sqrt(x87_[0]);
                return;
            }
            if ((decoded.reg & 7) == 7 && decoded.rm.register_index == Rsp) { // FRNDINT
                if (x87_depth_ == 0) {
                    throw Error("x87 stack underflow");
                }
                x87_[0] = x87_round(x87_[0]);
                return;
            }
            if ((decoded.reg & 7) == 6 && decoded.rm.register_index == Rbx) { // FPATAN
                if (x87_depth_ < 2) {
                    throw Error("x87 stack underflow");
                }
                x87_[1] = std::atan2(x87_[1], x87_[0]);
                x87_pop();
                return;
            }
            throw Error("unsupported x87 D9 register instruction");
        }
        switch (decoded.reg & 7) {
        case 0: // FLD m32real
            x87_push(std::bit_cast<float>(memory_.read32(decoded.rm.address)));
            return;
        case 2: // FST m32real
        case 3: // FSTP m32real
            if (x87_depth_ == 0) {
                throw Error("x87 stack underflow");
            }
            memory_.write32(decoded.rm.address,
                            std::bit_cast<std::uint32_t>(static_cast<float>(x87_[0])));
            if ((decoded.reg & 7) == 3) {
                x87_pop();
            }
            return;
        case 5: // FLDCW m2byte
            x87_control_ = static_cast<std::uint16_t>(read_operand(decoded.rm, 16));
            return;
        case 7: // FNSTCW m2byte
            write_operand(decoded.rm, 16, x87_control_);
            return;
        default:
            throw Error("unsupported x87 D9 memory instruction");
        }
    }
    case 0xda: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register) {
            throw Error("unsupported x87 DA register instruction");
        }
        if (x87_depth_ == 0) {
            throw Error("x87 stack underflow");
        }
        const auto operation = decoded.reg & 7;
        const auto operand =
            static_cast<long double>(static_cast<std::int32_t>(memory_.read32(decoded.rm.address)));
        switch (operation) {
        case 0: // FIADD m32int
            x87_[0] += operand;
            return;
        case 1: // FIMUL m32int
            x87_[0] *= operand;
            return;
        case 2: // FICOM m32int
        case 3: // FICOMP m32int
            x87_compare(x87_[0], operand);
            if (operation == 3) {
                x87_pop();
            }
            return;
        case 4: // FISUB m32int
            x87_[0] -= operand;
            return;
        case 5: // FISUBR m32int
            x87_[0] = operand - x87_[0];
            return;
        case 6: // FIDIV m32int
            x87_[0] /= operand;
            return;
        case 7: // FIDIVR m32int
            x87_[0] = operand / x87_[0];
            return;
        }
        throw Error("invalid x87 DA operation");
    }
    case 0xdb: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register &&
            ((decoded.reg & 7) == 5 || (decoded.reg & 7) == 6)) { // FUCOMI/FCOMI ST,ST(i)
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if (x87_depth_ == 0 || target >= x87_depth_) {
                throw Error("x87 stack underflow");
            }
            x87_compare_flags(x87_[0], x87_[target]);
            return;
        }
        if (!decoded.rm.is_register && (decoded.reg & 7) == 0) { // FILD m32int
            x87_push(static_cast<long double>(
                static_cast<std::int32_t>(memory_.read32(decoded.rm.address))));
            return;
        }
        if (!decoded.rm.is_register &&
            ((decoded.reg & 7) == 2 || (decoded.reg & 7) == 3)) { // FIST/FISTP m32int
            if (x87_depth_ == 0) {
                throw Error("x87 stack underflow");
            }
            const auto rounded = x87_round(x87_[0]);
            if (!(rounded >= -2147483648.0L && rounded <= 2147483647.0L)) {
                // Masked invalid response: store the integer indefinite value and raise the
                // status flag. CPUEmu does not deliver unmasked x87 faults.
                memory_.write32(decoded.rm.address, 0x80000000U);
                x87_status_ |= 0x01;
            } else {
                memory_.write32(decoded.rm.address,
                                static_cast<std::uint32_t>(static_cast<std::int32_t>(rounded)));
            }
            if ((decoded.reg & 7) == 3) {
                x87_pop();
            }
            return;
        }
        if (decoded.rm.is_register && (decoded.reg & 7) == 4 && decoded.rm.register_index == Rdx) {
            // FNCLEX clears pending x87 exception state. CPUEmu does not defer x87 exceptions.
            x87_status_ &= 0x4700;
            return;
        }
        if (decoded.rm.is_register && (decoded.reg & 7) == 4 && decoded.rm.register_index == Rbx) {
            // FNINIT restores the architectural x87 control-word default.
            x87_control_ = 0x037f;
            x87_status_ = 0;
            x87_top_ = 0;
            x87_depth_ = 0;
            x87_.fill(0);
            return;
        }
        throw Error("unsupported x87 DB instruction");
    }
    case 0xdc: {
        const auto decoded = decode_rm(rex);
        if (x87_depth_ == 0) {
            throw Error("x87 stack underflow");
        }
        const auto operation = decoded.reg & 7;
        if (decoded.rm.is_register) {
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if (target >= x87_depth_) {
                throw Error("x87 stack underflow");
            }
            if (operation == 2 || operation == 3) { // FCOM/FCOMP ST(i)
                x87_compare(x87_[0], x87_[target]);
                if (operation == 3) {
                    x87_pop();
                }
                return;
            }
            const auto top = x87_[0];
            if (operation == 0) { // FADD ST(i), ST(0)
                x87_[target] += top;
            } else if (operation == 1) { // FMUL ST(i), ST(0)
                x87_[target] *= top;
            } else if (operation == 4) { // FSUBR ST(i), ST(0)
                x87_[target] = top - x87_[target];
            } else if (operation == 5) { // FSUB ST(i), ST(0)
                x87_[target] -= top;
            } else if (operation == 6) { // FDIVR ST(i), ST(0)
                x87_[target] = top / x87_[target];
            } else { // FDIV ST(i), ST(0)
                x87_[target] /= top;
            }
            return;
        }
        const auto operand =
            static_cast<long double>(std::bit_cast<double>(memory_.read64(decoded.rm.address)));
        if (operation == 2 || operation == 3) { // FCOM/FCOMP m64real
            x87_compare(x87_[0], operand);
            if (operation == 3) {
                x87_pop();
            }
        } else if (operation == 0) { // FADD m64real
            x87_[0] += operand;
        } else if (operation == 1) { // FMUL m64real
            x87_[0] *= operand;
        } else if (operation == 4) { // FSUB m64real
            x87_[0] -= operand;
        } else if (operation == 5) { // FSUBR m64real
            x87_[0] = operand - x87_[0];
        } else if (operation == 6) { // FDIV m64real
            x87_[0] /= operand;
        } else if (operation == 7) { // FDIVR m64real
            x87_[0] = operand / x87_[0];
        } else {
            throw Error("invalid x87 DC operation");
        }
        return;
    }
    case 0xdd: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register) {
            const auto operation = decoded.reg & 7;
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if (operation == 2 || operation == 3) { // FST/FSTP ST(i)
                if (x87_depth_ == 0 || target >= x87_depth_) {
                    throw Error("x87 stack underflow");
                }
                x87_[target] = x87_[0];
                if (operation == 3) {
                    x87_pop();
                }
                return;
            }
            if (operation == 4 || operation == 5) { // FUCOM/FUCOMP ST(i)
                if (x87_depth_ == 0 || target >= x87_depth_) {
                    throw Error("x87 stack underflow");
                }
                x87_compare(x87_[0], x87_[target]);
                if (operation == 5) {
                    x87_pop();
                }
                return;
            }
            throw Error("unsupported x87 DD register instruction");
        }
        switch (decoded.reg & 7) {
        case 0: // FLD m64real
            x87_push(std::bit_cast<double>(memory_.read64(decoded.rm.address)));
            return;
        case 2: // FST m64real
        case 3: // FSTP m64real
            if (x87_depth_ == 0) {
                throw Error("x87 stack underflow");
            }
            memory_.write64(decoded.rm.address,
                            std::bit_cast<std::uint64_t>(static_cast<double>(x87_[0])));
            if ((decoded.reg & 7) == 3) {
                x87_pop();
            }
            return;
        default:
            throw Error("unsupported x87 DD memory instruction");
        }
    }
    case 0xde: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register) {
            const auto operation = decoded.reg & 7;
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if ((operation == 0 || operation == 1 || operation == 4 || operation == 5 ||
                 operation == 6 || operation == 7) &&
                target < x87_depth_) {
                const auto top = x87_[0];
                if (operation == 0) { // FADDP ST(i), ST(0)
                    x87_[target] += top;
                } else if (operation == 1) { // FMULP ST(i), ST(0)
                    x87_[target] *= top;
                } else if (operation == 4) { // FSUBRP ST(i), ST(0)
                    x87_[target] = top - x87_[target];
                } else if (operation == 5) { // FSUBP ST(i), ST(0)
                    x87_[target] -= top;
                } else if (operation == 6) { // FDIVRP ST(i), ST(0)
                    x87_[target] = top / x87_[target];
                } else { // FDIVP ST(i), ST(0)
                    x87_[target] /= top;
                }
                x87_pop();
                return;
            }
        }
        throw Error("unsupported x87 DE instruction");
    }
    case 0xdf: {
        const auto decoded = decode_rm(rex);
        if (decoded.rm.is_register &&
            ((decoded.reg & 7) == 5 || (decoded.reg & 7) == 6)) { // FUCOMIP/FCOMIP ST,ST(i)
            const auto target = static_cast<std::size_t>(decoded.rm.register_index & 7);
            if (x87_depth_ == 0 || target >= x87_depth_) {
                throw Error("x87 stack underflow");
            }
            x87_compare_flags(x87_[0], x87_[target]);
            x87_pop();
            return;
        }
        if (decoded.rm.is_register && (decoded.reg & 7) == 4 &&
            decoded.rm.register_index == Rax) { // FNSTSW AX
            const auto status =
                static_cast<std::uint16_t>((x87_status_ & ~0x3800U) | (x87_top_ << 11));
            write_register(Rax, 16, status);
            return;
        }
        if (!decoded.rm.is_register && (decoded.reg & 7) == 5) { // FILD m64int
            x87_push(static_cast<long double>(
                static_cast<std::int64_t>(memory_.read64(decoded.rm.address))));
            return;
        }
        if (!decoded.rm.is_register &&
            ((decoded.reg & 7) == 2 || (decoded.reg & 7) == 3 ||
             (decoded.reg & 7) == 7)) { // FIST m16int / FISTP m16int / FISTP m64int
            if (x87_depth_ == 0) {
                throw Error("x87 stack underflow");
            }
            const auto operation = decoded.reg & 7;
            const auto rounded = x87_round(x87_[0]);
            if (operation == 7) {
                if (!(rounded >= -9223372036854775808.0L && rounded < 9223372036854775808.0L)) {
                    memory_.write64(decoded.rm.address, 0x8000000000000000ULL);
                    x87_status_ |= 0x01;
                } else {
                    memory_.write64(decoded.rm.address,
                                    static_cast<std::uint64_t>(static_cast<std::int64_t>(rounded)));
                }
            } else {
                if (!(rounded >= -32768.0L && rounded <= 32767.0L)) {
                    memory_.write16(decoded.rm.address, 0x8000U);
                    x87_status_ |= 0x01;
                } else {
                    memory_.write16(decoded.rm.address,
                                    static_cast<std::uint16_t>(static_cast<std::int16_t>(rounded)));
                }
            }
            if (operation != 2) {
                x87_pop();
            }
            return;
        }
        throw Error("unsupported x87 DF instruction");
    }
    case 0xc0:
    case 0xc1:
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3: {
        const bool byte_operation = opcode == 0xc0 || opcode == 0xd0 || opcode == 0xd2;
        const auto actual_width = byte_operation ? 8U : width;
        const bool immediate_count = opcode == 0xc0 || opcode == 0xc1;
        const auto decoded = decode_rm(rex, immediate_count ? 1U : 0U);
        const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
        const auto raw_count = immediate_count ? fetch8()
                               : (opcode == 0xd0 || opcode == 0xd1)
                                   ? 1U
                                   : static_cast<unsigned>(read_register(Rcx, 8));
        const auto count = static_cast<unsigned>(raw_count & (actual_width == 64 ? 63 : 31));
        auto value = read_operand(decoded.rm, actual_width) & mask_for(actual_width);
        if (count == 0) {
            return;
        }
        if (group == 0 || group == 1) {
            const auto rotate_count = count % actual_width;
            if (rotate_count == 0) {
                return;
            }
            const auto mask = mask_for(actual_width);
            value =
                group == 0
                    ? ((value << rotate_count) | (value >> (actual_width - rotate_count))) & mask
                    : ((value >> rotate_count) | (value << (actual_width - rotate_count))) & mask;
            write_operand(decoded.rm, actual_width, value);
            flags_ &= ~(flag_cf | flag_of);
            if ((group == 0 ? value & 1 : value & (1ULL << (actual_width - 1))) != 0) {
                flags_ |= flag_cf;
            }
            if (rotate_count == 1) {
                const bool high = (value & (1ULL << (actual_width - 1))) != 0;
                const bool comparison = group == 0 ? (flags_ & flag_cf) != 0
                                                   : (value & (1ULL << (actual_width - 2))) != 0;
                if (high != comparison) {
                    flags_ |= flag_of;
                }
            }
            return;
        }
        const auto original = value;
        bool carry = false;
        if (group == 4) {
            carry = count <= actual_width && ((original >> (actual_width - count)) & 1) != 0;
            value = count >= actual_width ? 0 : original << count;
        } else if (group == 5) {
            carry = count <= actual_width && ((original >> (count - 1)) & 1) != 0;
            value = count >= actual_width ? 0 : original >> count;
        } else if (group == 7) {
            carry = count >= actual_width ? ((original >> (actual_width - 1)) & 1) != 0
                                          : ((original >> (count - 1)) & 1) != 0;
            value = count >= actual_width
                        ? (sign_extend(original, actual_width) < 0 ? mask_for(actual_width) : 0)
                        : static_cast<std::uint64_t>(sign_extend(original, actual_width) >> count);
        } else {
            std::ostringstream stream;
            stream << "unsupported shift operation group " << static_cast<unsigned>(group)
                   << " at 0x" << std::hex << instruction_address;
            throw Error(stream.str());
        }
        write_operand(decoded.rm, actual_width, value);
        set_logic_flags(value, actual_width);
        if (carry) {
            flags_ |= flag_cf;
        }
        if (count == 1) {
            const bool original_high = (original & (1ULL << (actual_width - 1))) != 0;
            const bool result_high = (value & (1ULL << (actual_width - 1))) != 0;
            if ((group == 4 && original_high != result_high) || (group == 5 && original_high)) {
                flags_ |= flag_of;
            }
        }
        return;
    }
    case 0xc2: {
        const auto adjustment = fetch16();
        rip_ = pop64();
        registers_[Rsp] += adjustment;
        return;
    }
    case 0xc3:
        rip_ = pop64();
        return;
    case 0xc6:
    case 0xc7: {
        const auto decoded = decode_rm(rex, opcode == 0xc6 ? 1U : (operand16 ? 2U : 4U));
        if ((decoded.reg & 7) != 0) {
            throw Error("unsupported immediate move instruction group");
        }
        if (opcode == 0xc6) {
            write_operand(decoded.rm, 8, fetch8());
            return;
        }
        const auto immediate = operand16 ? static_cast<std::uint64_t>(fetch16()) : fetch32();
        const auto value = width == 64 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                             static_cast<std::int32_t>(immediate)))
                                       : immediate;
        write_operand(decoded.rm, width, value);
        return;
    }
    case 0xc9:
        registers_[Rsp] = registers_[Rbp];
        registers_[Rbp] = pop64();
        return;
    case 0xe8: {
        const auto displacement = static_cast<std::int32_t>(fetch32());
        push64(rip_);
        rip_ += displacement;
        return;
    }
    case 0xe9:
        rip_ += static_cast<std::int32_t>(fetch32());
        return;
    case 0xeb:
        rip_ += static_cast<std::int8_t>(fetch8());
        return;
    case 0xf6:
    case 0xf7: {
        // The TEST subgroups (reg 0 and 1) carry a trailing immediate, which the RIP-relative
        // addressing of the memory operand must account for.
        const auto pending_group = static_cast<std::uint8_t>((memory_.read8(rip_) >> 3) & 7);
        const auto pending_immediate =
            pending_group <= 1 ? (opcode == 0xf6 ? 1U : (operand16 ? 2U : 4U)) : 0U;
        const auto decoded = decode_rm(rex, pending_immediate);
        const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
        const auto actual_width = opcode == 0xf6 ? 8U : width;
        const auto value = read_operand(decoded.rm, actual_width);
        if (group == 0) {
            const auto immediate = opcode == 0xf6       ? fetch8()
                                   : actual_width == 16 ? fetch16()
                                                        : fetch32();
            set_logic_flags(value & immediate, actual_width);
            return;
        }
        if (group == 2) {
            write_operand(decoded.rm, actual_width, ~value);
            return;
        }
        if (group == 3) {
            const auto result = 0 - value;
            write_operand(decoded.rm, actual_width, result);
            set_sub_flags(0, value, result, actual_width);
            return;
        }
        if (group == 4 || group == 5) {
            std::uint64_t low = 0;
            std::uint64_t high = 0;
            bool overflow = false;
            if (actual_width == 64) {
                if (group == 4) {
                    low = _umul128(registers_[Rax], value, &high);
                    overflow = high != 0;
                } else {
                    auto signed_high = std::int64_t{};
                    low = static_cast<std::uint64_t>(
                        _mul128(static_cast<std::int64_t>(registers_[Rax]),
                                static_cast<std::int64_t>(value), &signed_high));
                    high = static_cast<std::uint64_t>(signed_high);
                    overflow = signed_high != (static_cast<std::int64_t>(low) < 0 ? -1 : 0);
                }
                registers_[Rax] = low;
                registers_[Rdx] = high;
            } else if (group == 4) {
                const auto product = read_register(Rax, actual_width) * value;
                low = product & mask_for(actual_width);
                high = product >> actual_width;
                overflow = high != 0;
                if (actual_width == 8) {
                    write_register(Rax, 16, product);
                } else {
                    write_register(Rax, actual_width, low);
                    write_register(Rdx, actual_width, high);
                }
            } else {
                const auto product = sign_extend(read_register(Rax, actual_width), actual_width) *
                                     sign_extend(value, actual_width);
                low = static_cast<std::uint64_t>(product) & mask_for(actual_width);
                high = static_cast<std::uint64_t>(product) >> actual_width;
                overflow = product != sign_extend(low, actual_width);
                if (actual_width == 8) {
                    write_register(Rax, 16, static_cast<std::uint64_t>(product));
                } else {
                    write_register(Rax, actual_width, low);
                    write_register(Rdx, actual_width, high);
                }
            }
            flags_ &= ~(flag_cf | flag_of);
            if (overflow) {
                flags_ |= flag_cf | flag_of;
            }
            return;
        }
        if (group == 6 || group == 7) {
            if (value == 0) {
                throw Error("guest integer divide by zero");
            }
            std::uint64_t quotient = 0;
            std::uint64_t remainder = 0;
            if (actual_width == 64) {
                if (group == 6) {
                    quotient =
                        divide_unsigned_128(registers_[Rdx], registers_[Rax], value, remainder);
                } else {
                    const bool numerator_negative = (registers_[Rdx] >> 63) != 0;
                    const bool divisor_negative = (value >> 63) != 0;
                    auto high = registers_[Rdx];
                    auto low = registers_[Rax];
                    if (numerator_negative) {
                        low = ~low + 1;
                        high = ~high + (low == 0 ? 1 : 0);
                    }
                    const auto divisor_magnitude = divisor_negative ? (~value + 1) : value;
                    quotient = divide_unsigned_128(high, low, divisor_magnitude, remainder);
                    const bool result_negative = numerator_negative != divisor_negative;
                    if ((!result_negative &&
                         quotient > static_cast<std::uint64_t>(
                                        std::numeric_limits<std::int64_t>::max())) ||
                        (result_negative && quotient > (1ULL << 63))) {
                        throw Error("guest integer divide overflow");
                    }
                    if (result_negative) {
                        quotient = ~quotient + 1;
                    }
                    if (numerator_negative && remainder != 0) {
                        remainder = ~remainder + 1;
                    }
                }
            } else {
                const auto mask = mask_for(actual_width);
                const auto numerator = actual_width == 8
                                           ? read_register(Rax, 16)
                                           : ((read_register(Rdx, actual_width) << actual_width) |
                                              read_register(Rax, actual_width));
                if (group == 6) {
                    quotient = numerator / value;
                    remainder = numerator % value;
                    if (quotient > mask) {
                        throw Error("guest integer divide overflow");
                    }
                } else {
                    const auto numerator_width = actual_width * 2;
                    const auto signed_numerator = sign_extend(numerator, numerator_width);
                    const auto signed_divisor = sign_extend(value, actual_width);
                    const auto signed_quotient = signed_numerator / signed_divisor;
                    const auto signed_remainder = signed_numerator % signed_divisor;
                    const auto minimum = -(1LL << (actual_width - 1));
                    const auto maximum = (1LL << (actual_width - 1)) - 1;
                    if (signed_quotient < minimum || signed_quotient > maximum) {
                        throw Error("guest integer divide overflow");
                    }
                    quotient = static_cast<std::uint64_t>(signed_quotient) & mask;
                    remainder = static_cast<std::uint64_t>(signed_remainder) & mask;
                }
            }
            if (actual_width == 8) {
                write_register(Rax, 16, quotient | (remainder << 8));
            } else {
                write_register(Rax, actual_width, quotient);
                write_register(Rdx, actual_width, remainder);
            }
            return;
        }
        std::ostringstream stream;
        stream << "unsupported F6/F7 instruction group " << static_cast<unsigned>(group) << " at 0x"
               << std::hex << instruction_address;
        throw Error(stream.str());
    }
    case 0xfe: {
        const auto decoded = decode_rm(rex);
        const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
        if (group != 0 && group != 1) {
            throw Error("unsupported FE instruction group");
        }
        const auto old = read_operand(decoded.rm, 8);
        const auto result = group == 0 ? old + 1 : old - 1;
        const auto carry = flags_ & flag_cf;
        write_operand(decoded.rm, 8, result);
        if (group == 0) {
            set_add_flags(old, 1, result, 8);
        } else {
            set_sub_flags(old, 1, result, 8);
        }
        flags_ = (flags_ & ~flag_cf) | carry;
        return;
    }
    case 0xff: {
        const auto decoded = decode_rm(rex);
        const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
        if (group == 0 || group == 1) {
            const auto old = read_operand(decoded.rm, width);
            const auto result = group == 0 ? old + 1 : old - 1;
            const auto carry = flags_ & flag_cf;
            write_operand(decoded.rm, width, result);
            if (group == 0) {
                set_add_flags(old, 1, result, width);
            } else {
                set_sub_flags(old, 1, result, width);
            }
            flags_ = (flags_ & ~flag_cf) | carry;
            return;
        }
        if (group == 2) {
            push64(rip_);
            rip_ = read_operand(decoded.rm, long_mode_ ? 64U : 32U);
            return;
        }
        if (group == 4) {
            rip_ = read_operand(decoded.rm, long_mode_ ? 64U : 32U);
            return;
        }
        if (group == 6) {
            push64(read_operand(decoded.rm, long_mode_ ? 64U : 32U));
            return;
        }
        throw Error("unsupported FF instruction group");
    }
    case 0x05: {
        const auto raw_immediate = width == 16 ? static_cast<std::uint64_t>(fetch16()) : fetch32();
        const auto immediate = width == 64 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                 static_cast<std::int32_t>(raw_immediate)))
                                           : raw_immediate;
        const auto left = read_register(Rax, width);
        const auto result = left + immediate;
        write_register(Rax, width, result);
        set_add_flags(left, immediate, result, width);
        return;
    }
    case 0x04: {
        const auto immediate = fetch8();
        const auto left = read_register(Rax, 8);
        const auto result = left + immediate;
        write_register(Rax, 8, result);
        set_add_flags(left, immediate, result, 8);
        return;
    }
    case 0x0d:
    case 0x25:
    case 0x35: {
        const auto raw_immediate = width == 16 ? static_cast<std::uint64_t>(fetch16()) : fetch32();
        const auto immediate = width == 64 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                 static_cast<std::int32_t>(raw_immediate)))
                                           : raw_immediate;
        const auto left = read_register(Rax, width);
        const auto result = opcode == 0x0d   ? left | immediate
                            : opcode == 0x25 ? left & immediate
                                             : left ^ immediate;
        write_register(Rax, width, result);
        set_logic_flags(result, width);
        return;
    }
    case 0x0c:
    case 0x24:
    case 0x34: {
        const auto immediate = fetch8();
        const auto left = read_register(Rax, 8);
        const auto result = opcode == 0x0c   ? left | immediate
                            : opcode == 0x24 ? left & immediate
                                             : left ^ immediate;
        write_register(Rax, 8, result);
        set_logic_flags(result, 8);
        return;
    }
    case 0x2d: {
        const auto raw_immediate = width == 16 ? static_cast<std::uint64_t>(fetch16()) : fetch32();
        const auto immediate = width == 64 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                 static_cast<std::int32_t>(raw_immediate)))
                                           : raw_immediate;
        const auto left = read_register(Rax, width);
        const auto result = left - immediate;
        write_register(Rax, width, result);
        set_sub_flags(left, immediate, result, width);
        return;
    }
    case 0x2c: {
        const auto immediate = fetch8();
        const auto left = read_register(Rax, 8);
        const auto result = left - immediate;
        write_register(Rax, 8, result);
        set_sub_flags(left, immediate, result, 8);
        return;
    }
    case 0x3c: {
        const auto immediate = fetch8();
        const auto left = read_register(Rax, 8);
        set_sub_flags(left, immediate, left - immediate, 8);
        return;
    }
    case 0x3d: {
        const auto raw_immediate = width == 16 ? static_cast<std::uint64_t>(fetch16()) : fetch32();
        const auto immediate = width == 64 ? static_cast<std::uint64_t>(static_cast<std::int64_t>(
                                                 static_cast<std::int32_t>(raw_immediate)))
                                           : raw_immediate;
        const auto left = read_register(Rax, width);
        set_sub_flags(left, immediate, left - immediate, width);
        return;
    }
    case 0xa8: {
        const auto immediate = fetch8();
        set_logic_flags(read_register(Rax, 8) & immediate, 8);
        return;
    }
    case 0xa0:
    case 0xa1:
    case 0xa2:
    case 0xa3: {
        const auto address = segment_base_ + (address32_ ? fetch32() : fetch64());
        const auto actual_width = opcode == 0xa0 || opcode == 0xa2 ? 8U : width;
        if (opcode == 0xa0 || opcode == 0xa1) {
            const Operand source{false, 0, address, false};
            write_register(Rax, actual_width, read_operand(source, actual_width));
        } else {
            const Operand destination{false, 0, address, false};
            write_operand(destination, actual_width, read_register(Rax, actual_width));
        }
        return;
    }
    case 0xa9: {
        const auto immediate = width == 16 ? fetch16() : fetch32();
        set_logic_flags(read_register(Rax, width) & immediate, width);
        return;
    }
    case 0x99:
        if (width == 16) { // CWD
            write_register(Rdx, 16, (read_register(Rax, 16) & 0x8000) != 0 ? 0xffff : 0);
        } else if (width == 32) { // CDQ
            write_register(Rdx, 32,
                           (read_register(Rax, 32) & 0x80000000ULL) != 0 ? 0xffffffffULL : 0);
        } else { // CQO
            registers_[Rdx] = (registers_[Rax] & 0x8000000000000000ULL) != 0 ? ~0ULL : 0;
        }
        return;
    case 0xa4:
    case 0xa5: {
        const auto element_width = opcode == 0xa4 ? 8U : width;
        const auto element_size = element_width / 8;
        const auto address_mask = address32_ ? UINT32_MAX : UINT64_MAX;
        auto count = repeat_prefix != 0 ? registers_[Rcx] & address_mask : 1ULL;
        const auto step = (flags_ & flag_df) != 0 ? -static_cast<std::int64_t>(element_size)
                                                  : static_cast<std::int64_t>(element_size);
        while (count != 0) {
            const auto value = element_width == 8    ? memory_.read8(registers_[Rsi])
                               : element_width == 16 ? memory_.read16(registers_[Rsi])
                               : element_width == 32 ? memory_.read32(registers_[Rsi])
                                                     : memory_.read64(registers_[Rsi]);
            if (element_width == 8) {
                memory_.write8(registers_[Rdi], static_cast<std::uint8_t>(value));
            } else if (element_width == 16) {
                memory_.write16(registers_[Rdi], static_cast<std::uint16_t>(value));
            } else if (element_width == 32) {
                memory_.write32(registers_[Rdi], static_cast<std::uint32_t>(value));
            } else {
                memory_.write64(registers_[Rdi], value);
            }
            registers_[Rsi] = (registers_[Rsi] + step) & address_mask;
            registers_[Rdi] = (registers_[Rdi] + step) & address_mask;
            --count;
        }
        if (repeat_prefix != 0) {
            registers_[Rcx] = count & address_mask;
        }
        return;
    }
    case 0xaa:
    case 0xab: {
        const auto element_width = opcode == 0xaa ? 8U : width;
        const auto element_size = element_width / 8;
        const auto address_mask = address32_ ? UINT32_MAX : UINT64_MAX;
        auto count = repeat_prefix != 0 ? registers_[Rcx] & address_mask : 1ULL;
        const auto step = (flags_ & flag_df) != 0 ? -static_cast<std::int64_t>(element_size)
                                                  : static_cast<std::int64_t>(element_size);
        const auto value = read_register(Rax, element_width);
        while (count != 0) {
            if (element_width == 8) {
                memory_.write8(registers_[Rdi], static_cast<std::uint8_t>(value));
            } else if (element_width == 16) {
                memory_.write16(registers_[Rdi], static_cast<std::uint16_t>(value));
            } else if (element_width == 32) {
                memory_.write32(registers_[Rdi], static_cast<std::uint32_t>(value));
            } else {
                memory_.write64(registers_[Rdi], value);
            }
            registers_[Rdi] = (registers_[Rdi] + step) & address_mask;
            --count;
        }
        if (repeat_prefix != 0) {
            registers_[Rcx] = count & address_mask;
        }
        return;
    }
    case 0xae:
    case 0xaf: {
        const auto element_width = opcode == 0xae ? 8U : width;
        const auto element_size = element_width / 8;
        const auto address_mask = address32_ ? UINT32_MAX : UINT64_MAX;
        auto count = repeat_prefix != 0 ? registers_[Rcx] & address_mask : 1ULL;
        const auto step = (flags_ & flag_df) != 0 ? -static_cast<std::int64_t>(element_size)
                                                  : static_cast<std::int64_t>(element_size);
        const auto accumulator = read_register(Rax, element_width);
        while (count != 0) {
            const auto address = registers_[Rdi] & address_mask;
            const auto value = element_width == 8    ? memory_.read8(address)
                               : element_width == 16 ? memory_.read16(address)
                               : element_width == 32 ? memory_.read32(address)
                                                     : memory_.read64(address);
            set_sub_flags(accumulator, value, accumulator - value, element_width);
            registers_[Rdi] = (registers_[Rdi] + step) & address_mask;
            --count;
            if (repeat_prefix == 0 || (repeat_prefix == 0xf3 && (flags_ & flag_zf) == 0) ||
                (repeat_prefix == 0xf2 && (flags_ & flag_zf) != 0)) {
                break;
            }
        }
        if (repeat_prefix != 0) {
            registers_[Rcx] = count & address_mask;
        }
        return;
    }
    case 0xfc:
        flags_ &= ~flag_df;
        return;
    case 0xfd:
        flags_ |= flag_df;
        return;
    case 0xf5:
        flags_ ^= flag_cf;
        return;
    case 0xf8:
        flags_ &= ~flag_cf;
        return;
    case 0xf9:
        flags_ |= flag_cf;
        return;
    case 0x0f: {
        const auto second = fetch8();
        const auto xmm_low_float = [&](unsigned index) {
            return std::bit_cast<float>(static_cast<std::uint32_t>(xmm_[index][0] & 0xffffffffULL));
        };
        const auto set_xmm_low_float = [&](unsigned index, float value) {
            xmm_[index][0] =
                (xmm_[index][0] & 0xffffffff00000000ULL) | std::bit_cast<std::uint32_t>(value);
        };
        const auto xmm_low_double = [&](unsigned index) {
            return std::bit_cast<double>(xmm_[index][0]);
        };
        const auto set_xmm_low_double = [&](unsigned index, double value) {
            xmm_[index][0] = std::bit_cast<std::uint64_t>(value);
        };
        if (second == 0x38) {
            const auto third = fetch8();
            if ((third == 0xf0 || third == 0xf1) && repeat_prefix == 0) { // MOVBE
                const auto decoded = decode_rm(rex);
                if (decoded.rm.is_register) {
                    throw Error("MOVBE requires a memory operand");
                }
                const auto swap_bytes = [&](std::uint64_t value) {
                    if (width == 16) {
                        return static_cast<std::uint64_t>(
                            static_cast<std::uint16_t>((value << 8) | (value >> 8)));
                    }
                    if (width == 32) {
                        return static_cast<std::uint64_t>(
                            _byteswap_ulong(static_cast<unsigned long>(value)));
                    }
                    return _byteswap_uint64(value);
                };
                if (third == 0xf0) {
                    write_register(decoded.reg, width, swap_bytes(read_operand(decoded.rm, width)));
                } else {
                    write_operand(decoded.rm, width, swap_bytes(read_register(decoded.reg, width)));
                }
                return;
            }
            if ((third == 0xf0 || third == 0xf1) && repeat_prefix == 0xf2) { // CRC32
                const auto decoded = decode_rm(rex);
                const auto source_width =
                    third == 0xf0 ? 8U : ((rex & 8) != 0 ? 64U : (operand16 ? 16U : 32U));
                const auto source = read_operand(decoded.rm, source_width);
                const auto accumulator = static_cast<std::uint32_t>(registers_[decoded.reg]);
                const auto result = crc32c(accumulator, source, source_width);
                write_register(decoded.reg, (rex & 8) != 0 ? 64U : 32U, result);
                return;
            }
            if (third == 0x00 && operand16) { // PSHUFB xmm, xmm/m128
                const auto decoded = decode_rm(rex);
                const auto control =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto source = xmm_[decoded.reg];
                std::array<std::uint64_t, 2> result{};
                for (unsigned byte = 0; byte < 16; ++byte) {
                    const auto selector =
                        static_cast<std::uint8_t>(control[byte / 8] >> ((byte % 8) * 8));
                    if ((selector & 0x80) == 0) {
                        const auto source_byte = static_cast<std::uint8_t>(
                            source[(selector & 0x0f) / 8] >> (((selector & 0x0f) % 8) * 8));
                        result[byte / 8] |= static_cast<std::uint64_t>(source_byte)
                                            << ((byte % 8) * 8);
                    }
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third >= 0x01 && third <= 0x07 && operand16) {
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                std::array<std::uint64_t, 2> result{};
                const auto signed_lane = [](const std::array<std::uint64_t, 2> &value,
                                            unsigned lane, unsigned lane_bits) {
                    const auto shift = (lane * lane_bits) % 64;
                    const auto mask = (1ULL << lane_bits) - 1;
                    const auto raw = (value[(lane * lane_bits) / 64] >> shift) & mask;
                    const auto sign = 1ULL << (lane_bits - 1);
                    return static_cast<std::int64_t>((raw ^ sign) - sign);
                };
                const auto put_lane = [&](unsigned lane, unsigned lane_bits, std::uint64_t value) {
                    const auto shift = (lane * lane_bits) % 64;
                    const auto mask = (1ULL << lane_bits) - 1;
                    result[(lane * lane_bits) / 64] |= (value & mask) << shift;
                };
                if (third == 0x04) { // PMADDUBSW
                    for (unsigned lane = 0; lane < 8; ++lane) {
                        std::int64_t sum = 0;
                        for (unsigned byte = 0; byte < 2; ++byte) {
                            const auto index = lane * 2 + byte;
                            const auto shift = (index % 8) * 8;
                            const auto left =
                                static_cast<std::uint8_t>(destination[index / 8] >> shift);
                            const auto right = static_cast<std::int8_t>(source[index / 8] >> shift);
                            sum += static_cast<std::int64_t>(left) * right;
                        }
                        sum = std::clamp<std::int64_t>(sum, -32768, 32767);
                        put_lane(lane, 16, static_cast<std::uint64_t>(sum));
                    }
                } else {
                    const bool dword = third == 0x02 || third == 0x06;
                    const bool subtract = third >= 0x05;
                    const bool saturate = third == 0x03 || third == 0x07;
                    const unsigned lane_bits = dword ? 32U : 16U;
                    const unsigned pairs_per_input = 64 / lane_bits;
                    for (unsigned input = 0; input < 2; ++input) {
                        const auto &value = input == 0 ? destination : source;
                        for (unsigned pair = 0; pair < pairs_per_input; ++pair) {
                            const auto left = signed_lane(value, pair * 2, lane_bits);
                            const auto right = signed_lane(value, pair * 2 + 1, lane_bits);
                            auto combined = subtract ? left - right : left + right;
                            if (saturate) {
                                combined = std::clamp<std::int64_t>(combined, -32768, 32767);
                            }
                            put_lane(input * pairs_per_input + pair, lane_bits,
                                     static_cast<std::uint64_t>(combined));
                        }
                    }
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third >= 0x08 && third <= 0x0a && operand16) { // PSIGNB/W/D
                const auto decoded = decode_rm(rex);
                const auto control =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto source = xmm_[decoded.reg];
                const unsigned lane_bits = 8U << (third - 0x08);
                const auto lane_mask = (1ULL << lane_bits) - 1;
                const auto sign_bit = 1ULL << (lane_bits - 1);
                std::array<std::uint64_t, 2> result{};
                for (unsigned lane = 0; lane < 128 / lane_bits; ++lane) {
                    const auto shift = (lane * lane_bits) % 64;
                    const auto half = (lane * lane_bits) / 64;
                    const auto value = (source[half] >> shift) & lane_mask;
                    const auto sign = (control[half] >> shift) & lane_mask;
                    const auto signed_value =
                        sign == 0 ? 0 : ((sign & sign_bit) != 0 ? -value : value) & lane_mask;
                    result[half] |= signed_value << shift;
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third == 0x0b && operand16) { // PMULHRSW
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                std::array<std::uint64_t, 2> result{};
                for (unsigned lane = 0; lane < 8; ++lane) {
                    const auto shift = (lane % 4) * 16;
                    const auto left = static_cast<std::int16_t>(destination[lane / 4] >> shift);
                    const auto right = static_cast<std::int16_t>(source[lane / 4] >> shift);
                    const auto rounded = (static_cast<std::int32_t>(left) * right + 0x4000) >> 15;
                    result[lane / 4] |=
                        static_cast<std::uint64_t>(static_cast<std::uint16_t>(rounded)) << shift;
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third == 0x17 && operand16) { // PTEST
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                flags_ &= ~(flag_cf | flag_pf | flag_af | flag_zf | flag_sf | flag_of);
                if (((source[0] & destination[0]) | (source[1] & destination[1])) == 0) {
                    flags_ |= flag_zf;
                }
                if (((source[0] & ~destination[0]) | (source[1] & ~destination[1])) == 0) {
                    flags_ |= flag_cf;
                }
                return;
            }
            if (third == 0x2b && operand16) { // PACKUSDW
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                std::array<std::uint64_t, 2> result{};
                for (unsigned input = 0; input < 2; ++input) {
                    const auto &value = input == 0 ? destination : source;
                    for (unsigned lane = 0; lane < 4; ++lane) {
                        const auto signed_value =
                            static_cast<std::int32_t>(value[lane / 2] >> ((lane % 2) * 32));
                        const auto saturated = std::clamp<std::int64_t>(signed_value, 0, 65535);
                        const auto output_lane = input * 4 + lane;
                        result[output_lane / 4] |= static_cast<std::uint64_t>(saturated)
                                                   << ((output_lane % 4) * 16);
                    }
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third >= 0x38 && third <= 0x3f && operand16) { // Packed integer min/max
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                const bool maximum = third >= 0x3c;
                const auto operation = static_cast<std::uint8_t>(third - (maximum ? 0x3c : 0x38));
                const unsigned lane_bits = operation == 0 ? 8U : (operation == 2 ? 16U : 32U);
                const bool signed_lanes = operation <= 1;
                const auto lane_mask = (1ULL << lane_bits) - 1;
                std::array<std::uint64_t, 2> result{};
                for (unsigned lane = 0; lane < 128 / lane_bits; ++lane) {
                    const auto shift = (lane * lane_bits) % 64;
                    const auto half = (lane * lane_bits) / 64;
                    const auto left = (destination[half] >> shift) & lane_mask;
                    const auto right = (source[half] >> shift) & lane_mask;
                    const bool choose_right =
                        signed_lanes
                            ? (maximum
                                   ? sign_extend(right, lane_bits) > sign_extend(left, lane_bits)
                                   : sign_extend(right, lane_bits) < sign_extend(left, lane_bits))
                            : (maximum ? right > left : right < left);
                    result[half] |= (choose_right ? right : left) << shift;
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third == 0x40 && operand16) { // PMULLD
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                std::array<std::uint64_t, 2> result{};
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto shift = (lane % 2) * 32;
                    const auto left = static_cast<std::int32_t>(destination[lane / 2] >> shift);
                    const auto right = static_cast<std::int32_t>(source[lane / 2] >> shift);
                    const auto product = static_cast<std::uint32_t>(
                        static_cast<std::int64_t>(left) * static_cast<std::int64_t>(right));
                    result[lane / 2] |= static_cast<std::uint64_t>(product) << shift;
                }
                xmm_[decoded.reg] = result;
                return;
            }
            if (third >= 0x1c && third <= 0x1e && operand16) { // PABSB/PABSW/PABSD
                const auto decoded = decode_rm(rex);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto lane_bits = 8U << (third - 0x1c);
                const auto lane_mask = (1ULL << lane_bits) - 1;
                const auto sign_bit = 1ULL << (lane_bits - 1);
                std::array<std::uint64_t, 2> result{};
                for (unsigned lane = 0; lane < 128 / lane_bits; ++lane) {
                    const auto shift = (lane * lane_bits) % 64;
                    const auto half = (lane * lane_bits) / 64;
                    const auto value = (source[half] >> shift) & lane_mask;
                    const auto magnitude =
                        (value & sign_bit) != 0 ? (~value + 1) & lane_mask : value;
                    result[half] |= magnitude << shift;
                }
                xmm_[decoded.reg] = result;
                return;
            }
            std::ostringstream stream;
            stream << "unsupported 0F 38 instruction 0x" << std::hex << static_cast<unsigned>(third)
                   << " at 0x" << instruction_address;
            throw Error(stream.str());
        }
        if (second == 0xae) {
            const auto decoded = decode_rm(rex);
            if (decoded.rm.is_register) {
                const auto operation = decoded.reg & 7;
                if (decoded.rm.register_index == 0 && operation >= 5 && operation <= 7) {
                    // LFENCE/MFENCE/SFENCE. Guest execution is single-threaded and all memory
                    // accesses complete synchronously, so the architectural ordering is already
                    // enforced by the interpreter.
                    return;
                }
                throw Error("unsupported 0F AE register instruction");
            }
            if ((decoded.reg & 7) == 2) { // LDMXCSR
                mxcsr_ = memory_.read32(decoded.rm.address);
                return;
            }
            if ((decoded.reg & 7) == 3) { // STMXCSR
                memory_.write32(decoded.rm.address, mxcsr_);
                return;
            }
            throw Error("unsupported 0F AE memory instruction");
        }
        if (second == 0x3a) {
            const auto third = fetch8();
            if (third == 0x0f && operand16) { // PALIGNR xmm, xmm/m128, imm8
                const auto decoded = decode_rm(rex, 1U);
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto destination = xmm_[decoded.reg];
                const auto offset = static_cast<unsigned>(fetch8());
                std::array<std::uint64_t, 2> result{};
                for (unsigned byte = 0; byte < 16; ++byte) {
                    const auto input_byte = byte + offset;
                    if (input_byte < 32) {
                        const auto &input = input_byte < 16 ? source : destination;
                        const auto index = input_byte % 16;
                        const auto value =
                            static_cast<std::uint8_t>(input[index / 8] >> ((index % 8) * 8));
                        result[byte / 8] |= static_cast<std::uint64_t>(value) << ((byte % 8) * 8);
                    }
                }
                xmm_[decoded.reg] = result;
                return;
            }
            std::ostringstream stream;
            stream << "unsupported 0F 3A instruction 0x" << std::hex << static_cast<unsigned>(third)
                   << " at 0x" << instruction_address;
            throw Error(stream.str());
        }
        if (second == 0x2e || second == 0x2f) {
            const auto decoded = decode_rm(rex);
            const auto left = operand16 ? xmm_low_double(decoded.reg)
                                        : static_cast<double>(xmm_low_float(decoded.reg));
            const auto right =
                operand16 ? (decoded.rm.is_register
                                 ? xmm_low_double(decoded.rm.register_index)
                                 : std::bit_cast<double>(memory_.read64(decoded.rm.address)))
                          : static_cast<double>(
                                decoded.rm.is_register
                                    ? xmm_low_float(decoded.rm.register_index)
                                    : std::bit_cast<float>(memory_.read32(decoded.rm.address)));
            flags_ &= ~(flag_zf | flag_pf | flag_cf);
            if (std::isnan(left) || std::isnan(right)) {
                flags_ |= flag_zf | flag_pf | flag_cf;
            } else if (left < right) {
                flags_ |= flag_cf;
            } else if (left == right) {
                flags_ |= flag_zf;
            }
            return;
        }
        if (second == 0x51) { // SQRTPS/SQRTPD/SQRTSS/SQRTSD
            const auto decoded = decode_rm(rex);
            if (repeat_prefix == 0xf2) {
                const auto value = decoded.rm.is_register
                                       ? xmm_low_double(decoded.rm.register_index)
                                       : std::bit_cast<double>(memory_.read64(decoded.rm.address));
                set_xmm_low_double(decoded.reg, std::sqrt(value));
            } else if (repeat_prefix == 0xf3) {
                const auto value = decoded.rm.is_register
                                       ? xmm_low_float(decoded.rm.register_index)
                                       : std::bit_cast<float>(memory_.read32(decoded.rm.address));
                set_xmm_low_float(decoded.reg, std::sqrt(value));
            } else if (operand16) {
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                for (unsigned lane = 0; lane < 2; ++lane) {
                    xmm_[decoded.reg][lane] = std::bit_cast<std::uint64_t>(
                        std::sqrt(std::bit_cast<double>(source[lane])));
                }
            } else {
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto shift = (lane % 2) * 32;
                    const auto value =
                        std::bit_cast<float>(static_cast<std::uint32_t>(source[lane / 2] >> shift));
                    const auto result = std::bit_cast<std::uint32_t>(std::sqrt(value));
                    xmm_[decoded.reg][lane / 2] &= ~(0xffffffffULL << shift);
                    xmm_[decoded.reg][lane / 2] |= static_cast<std::uint64_t>(result) << shift;
                }
            }
            return;
        }
        if (repeat_prefix == 0xf2 && (second == 0x58 || second == 0x59 || second == 0x5c ||
                                      second == 0x5d || second == 0x5e || second == 0x5f)) {
            const auto decoded = decode_rm(rex);
            const auto left = xmm_low_double(decoded.reg);
            const auto right = decoded.rm.is_register
                                   ? xmm_low_double(decoded.rm.register_index)
                                   : std::bit_cast<double>(memory_.read64(decoded.rm.address));
            double result = 0;
            switch (second) {
            case 0x58:
                result = left + right;
                break;
            case 0x59:
                result = left * right;
                break;
            case 0x5c:
                result = left - right;
                break;
            case 0x5d:
                result = std::isnan(left) || std::isnan(right) || left == right
                             ? right
                             : std::min(left, right);
                break;
            case 0x5e:
                result = left / right;
                break;
            case 0x5f:
                result = std::isnan(left) || std::isnan(right) || left == right
                             ? right
                             : std::max(left, right);
                break;
            }
            set_xmm_low_double(decoded.reg, result);
            return;
        }
        if (repeat_prefix == 0xf3 && (second == 0x58 || second == 0x59 || second == 0x5c ||
                                      second == 0x5d || second == 0x5e || second == 0x5f)) {
            // Scalar single-precision arithmetic: ADDSS/SUBSS/MULSS/DIVSS.
            const auto decoded = decode_rm(rex);
            const auto left = xmm_low_float(decoded.reg);
            const auto right = decoded.rm.is_register
                                   ? xmm_low_float(decoded.rm.register_index)
                                   : std::bit_cast<float>(memory_.read32(decoded.rm.address));
            float result = 0;
            switch (second) {
            case 0x58:
                result = left + right;
                break;
            case 0x59:
                result = left * right;
                break;
            case 0x5c:
                result = left - right;
                break;
            case 0x5d:
                result = std::isnan(left) || std::isnan(right) || left == right
                             ? right
                             : std::min(left, right);
                break;
            case 0x5e:
                result = left / right;
                break;
            case 0x5f:
                result = std::isnan(left) || std::isnan(right) || left == right
                             ? right
                             : std::max(left, right);
                break;
            }
            set_xmm_low_float(decoded.reg, result);
            return;
        }
        if (second == 0x14 && repeat_prefix == 0 && !operand16) { // UNPCKLPS
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            xmm_[decoded.reg] = {
                (destination[0] & 0xffffffffULL) | ((source[0] & 0xffffffffULL) << 32),
                ((destination[0] >> 32) & 0xffffffffULL) | (source[0] & 0xffffffff00000000ULL)};
            return;
        }
        if (second == 0x15 && repeat_prefix == 0 && !operand16) { // UNPCKHPS
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            xmm_[decoded.reg] = {
                (destination[1] & 0xffffffffULL) | ((source[1] & 0xffffffffULL) << 32),
                ((destination[1] >> 32) & 0xffffffffULL) | (source[1] & 0xffffffff00000000ULL)};
            return;
        }
        if (operand16 && (second == 0x14 || second == 0x15)) { // UNPCKLPD/UNPCKHPD
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            xmm_[decoded.reg] = second == 0x14
                                    ? std::array<std::uint64_t, 2>{destination[0], source[0]}
                                    : std::array<std::uint64_t, 2>{destination[1], source[1]};
            return;
        }
        if (operand16 && (second == 0x58 || second == 0x59 || second == 0x5c || second == 0x5e)) {
            // Packed double arithmetic: ADDPD/MULPD/SUBPD/DIVPD.
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            for (unsigned lane = 0; lane < 2; ++lane) {
                const auto left = std::bit_cast<double>(xmm_[decoded.reg][lane]);
                const auto right = std::bit_cast<double>(source[lane]);
                const auto result = second == 0x58   ? left + right
                                    : second == 0x59 ? left * right
                                    : second == 0x5c ? left - right
                                                     : left / right;
                xmm_[decoded.reg][lane] = std::bit_cast<std::uint64_t>(result);
            }
            return;
        }
        if ((second == 0x12 && (repeat_prefix == 0xf2 || repeat_prefix == 0xf3)) ||
            (second == 0x16 && repeat_prefix == 0xf3)) {
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   second == 0x12 && repeat_prefix == 0xf2
                                                       ? 0
                                                       : memory_.read64(decoded.rm.address + 8)};
            if (repeat_prefix == 0xf2) { // MOVDDUP
                xmm_[decoded.reg] = {source[0], source[0]};
            } else {
                const auto lane = [&](unsigned index) {
                    return static_cast<std::uint32_t>(source[index / 2] >> ((index % 2) * 32));
                };
                const auto first = second == 0x12 ? lane(0) : lane(1);
                const auto second_lane = second == 0x12 ? lane(2) : lane(3);
                xmm_[decoded.reg] = {static_cast<std::uint64_t>(first) |
                                         (static_cast<std::uint64_t>(first) << 32),
                                     static_cast<std::uint64_t>(second_lane) |
                                         (static_cast<std::uint64_t>(second_lane) << 32)};
            }
            return;
        }
        if (operand16 && (second == 0x12 || second == 0x13 || second == 0x16 ||
                          second == 0x17)) { // MOVLPD/MOVHPD load and store
            const auto decoded = decode_rm(rex);
            if (decoded.rm.is_register) {
                // The register forms are reserved for these 66-prefixed moves.
                throw Error("MOVLPD/MOVHPD requires a memory operand");
            }
            auto &destination = xmm_[decoded.reg];
            if (second == 0x12) { // load the low quadword, upper unchanged
                destination[0] = memory_.read64(decoded.rm.address);
            } else if (second == 0x16) { // load the high quadword, lower unchanged
                destination[1] = memory_.read64(decoded.rm.address);
            } else if (second == 0x13) { // store the low quadword
                memory_.write64(decoded.rm.address, destination[0]);
            } else { // store the high quadword
                memory_.write64(decoded.rm.address, destination[1]);
            }
            return;
        }
        if (second == 0xf0 && repeat_prefix == 0xf2) { // LDDQU
            const auto decoded = decode_rm(rex);
            if (decoded.rm.is_register) {
                throw Error("LDDQU requires a memory operand");
            }
            xmm_[decoded.reg] = {memory_.read64(decoded.rm.address),
                                 memory_.read64(decoded.rm.address + 8)};
            return;
        }
        if ((second == 0x7c || second == 0x7d) &&
            (operand16 || repeat_prefix == 0xf2)) { // HADD/HSUB PS/PD
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            const bool subtract = second == 0x7d;
            if (operand16) {
                const auto horizontal = [&](const auto &value) {
                    const auto left = std::bit_cast<double>(value[0]);
                    const auto right = std::bit_cast<double>(value[1]);
                    return std::bit_cast<std::uint64_t>(subtract ? left - right : left + right);
                };
                xmm_[decoded.reg] = {horizontal(destination), horizontal(source)};
            } else {
                std::array<std::uint64_t, 2> result{};
                for (unsigned input = 0; input < 2; ++input) {
                    const auto &value = input == 0 ? destination : source;
                    for (unsigned pair = 0; pair < 2; ++pair) {
                        const auto bits0 = static_cast<std::uint32_t>(value[pair] & 0xffffffffULL);
                        const auto bits1 = static_cast<std::uint32_t>(value[pair] >> 32);
                        const auto left = std::bit_cast<float>(bits0);
                        const auto right = std::bit_cast<float>(bits1);
                        const auto combined = subtract ? left - right : left + right;
                        const auto lane = input * 2 + pair;
                        result[lane / 2] |=
                            static_cast<std::uint64_t>(std::bit_cast<std::uint32_t>(combined))
                            << ((lane % 2) * 32);
                    }
                }
                xmm_[decoded.reg] = result;
            }
            return;
        }
        if (second == 0xd0 && (operand16 || repeat_prefix == 0xf2)) { // ADDSUBPD/PS
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            if (operand16) {
                for (unsigned lane = 0; lane < 2; ++lane) {
                    const auto left = std::bit_cast<double>(xmm_[decoded.reg][lane]);
                    const auto right = std::bit_cast<double>(source[lane]);
                    xmm_[decoded.reg][lane] =
                        std::bit_cast<std::uint64_t>(lane == 0 ? left - right : left + right);
                }
            } else {
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto shift = (lane % 2) * 32;
                    const auto left = std::bit_cast<float>(
                        static_cast<std::uint32_t>(xmm_[decoded.reg][lane / 2] >> shift));
                    const auto right =
                        std::bit_cast<float>(static_cast<std::uint32_t>(source[lane / 2] >> shift));
                    const auto result = lane % 2 == 0 ? left - right : left + right;
                    const auto mask = 0xffffffffULL << shift;
                    xmm_[decoded.reg][lane / 2] =
                        (xmm_[decoded.reg][lane / 2] & ~mask) |
                        (static_cast<std::uint64_t>(std::bit_cast<std::uint32_t>(result)) << shift);
                }
            }
            return;
        }
        if (repeat_prefix == 0xf3 && second == 0x2a) {
            // CVTSI2SS: signed integer to scalar float.
            const auto decoded = decode_rm(rex);
            const auto value = read_operand(decoded.rm, (rex & 8) != 0 ? 64U : 32U);
            const float converted = (rex & 8) != 0
                                        ? static_cast<float>(static_cast<std::int64_t>(value))
                                        : static_cast<float>(static_cast<std::int32_t>(value));
            set_xmm_low_float(decoded.reg, converted);
            return;
        }
        if (repeat_prefix == 0xf2 && second == 0x2a) {
            const auto decoded = decode_rm(rex);
            const auto value = read_operand(decoded.rm, (rex & 8) != 0 ? 64U : 32U);
            const double converted = (rex & 8) != 0
                                         ? static_cast<double>(static_cast<std::int64_t>(value))
                                         : static_cast<double>(static_cast<std::int32_t>(value));
            set_xmm_low_double(decoded.reg, converted);
            return;
        }
        if (repeat_prefix == 0xf3 && second == 0x5a) { // CVTSS2SD
            const auto decoded = decode_rm(rex);
            const auto value = decoded.rm.is_register
                                   ? xmm_low_float(decoded.rm.register_index)
                                   : std::bit_cast<float>(memory_.read32(decoded.rm.address));
            set_xmm_low_double(decoded.reg, static_cast<double>(value));
            return;
        }
        if (repeat_prefix == 0xf2 && second == 0x5a) { // CVTSD2SS
            const auto decoded = decode_rm(rex);
            const auto value = decoded.rm.is_register
                                   ? xmm_low_double(decoded.rm.register_index)
                                   : std::bit_cast<double>(memory_.read64(decoded.rm.address));
            set_xmm_low_float(decoded.reg, static_cast<float>(value));
            return;
        }
        if (repeat_prefix == 0 && second == 0x5a) {
            const auto decoded = decode_rm(rex);
            if (operand16) { // CVTPD2PS
                const auto source =
                    decoded.rm.is_register
                        ? xmm_[decoded.rm.register_index]
                        : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                       memory_.read64(decoded.rm.address + 8)};
                const auto low = std::bit_cast<std::uint32_t>(
                    static_cast<float>(std::bit_cast<double>(source[0])));
                const auto high = std::bit_cast<std::uint32_t>(
                    static_cast<float>(std::bit_cast<double>(source[1])));
                xmm_[decoded.reg] = {
                    static_cast<std::uint64_t>(low) | (static_cast<std::uint64_t>(high) << 32), 0};
            } else { // CVTPS2PD
                const auto packed = decoded.rm.is_register ? xmm_[decoded.rm.register_index][0]
                                                           : memory_.read64(decoded.rm.address);
                const auto low = std::bit_cast<float>(static_cast<std::uint32_t>(packed));
                const auto high = std::bit_cast<float>(static_cast<std::uint32_t>(packed >> 32));
                xmm_[decoded.reg] = {
                    std::bit_cast<std::uint64_t>(static_cast<double>(low)),
                    std::bit_cast<std::uint64_t>(static_cast<double>(high)),
                };
            }
            return;
        }
        if (repeat_prefix == 0xf3 && second == 0x2c) {
            // CVTTSS2SI: scalar float to signed integer with truncation.
            const auto decoded = decode_rm(rex);
            const float value = decoded.rm.is_register
                                    ? xmm_low_float(decoded.rm.register_index)
                                    : std::bit_cast<float>(memory_.read32(decoded.rm.address));
            std::uint64_t result;
            if (std::isnan(value)) {
                result = (rex & 8) != 0 ? 0x8000000000000000ULL : 0x80000000ULL;
            } else if ((rex & 8) != 0) {
                result = value >= -9223372036854775808.0f && value < 9223372036854775808.0f
                             ? static_cast<std::uint64_t>(static_cast<std::int64_t>(value))
                             : 0x8000000000000000ULL;
            } else {
                result = value >= -2147483648.0f && value < 2147483648.0f
                             ? static_cast<std::uint64_t>(static_cast<std::int32_t>(value))
                             : 0x80000000ULL;
            }
            write_register(decoded.reg, (rex & 8) != 0 ? 64U : 32U, result);
            return;
        }
        if (repeat_prefix == 0xf2 && second == 0x2c) {
            const auto decoded = decode_rm(rex);
            const double value = decoded.rm.is_register
                                     ? xmm_low_double(decoded.rm.register_index)
                                     : std::bit_cast<double>(memory_.read64(decoded.rm.address));
            std::uint64_t result;
            if (std::isnan(value)) {
                result = (rex & 8) != 0 ? 0x8000000000000000ULL : 0x80000000ULL;
            } else if ((rex & 8) != 0) {
                result = value >= -9223372036854775808.0 && value < 9223372036854775808.0
                             ? static_cast<std::uint64_t>(static_cast<std::int64_t>(value))
                             : 0x8000000000000000ULL;
            } else {
                result = value >= -2147483648.0 && value < 2147483648.0
                             ? static_cast<std::uint64_t>(static_cast<std::int32_t>(value))
                             : 0x80000000ULL;
            }
            write_register(decoded.reg, (rex & 8) != 0 ? 64U : 32U, result);
            return;
        }
        if ((repeat_prefix == 0xf2 || repeat_prefix == 0xf3) && second == 0x2d) {
            // CVTSS2SI/CVTSD2SI round per the MXCSR rounding control instead of truncating.
            const auto decoded = decode_rm(rex);
            const auto double_source = repeat_prefix == 0xf2;
            const long double value =
                decoded.rm.is_register
                    ? (double_source
                           ? static_cast<long double>(xmm_low_double(decoded.rm.register_index))
                           : static_cast<long double>(xmm_low_float(decoded.rm.register_index)))
                    : (double_source ? static_cast<long double>(std::bit_cast<double>(
                                           memory_.read64(decoded.rm.address)))
                                     : static_cast<long double>(std::bit_cast<float>(
                                           memory_.read32(decoded.rm.address))));
            const auto rounding = (mxcsr_ >> 13) & 3U;
            double rounded = value;
            switch (rounding) {
            case 1: // down
                rounded = std::floor(value);
                break;
            case 2: // up
                rounded = std::ceil(value);
                break;
            case 3: // truncate
                rounded = std::trunc(value);
                break;
            default: {
                // Nearest-even computed without depending on the host FP environment.
                const auto floored = std::floor(value);
                const auto fraction = value - floored;
                if (fraction > 0.5) {
                    rounded = floored + 1.0;
                } else if (fraction < 0.5) {
                    rounded = floored;
                } else {
                    rounded = std::fmod(floored, 2.0) == 0.0 ? floored : floored + 1.0;
                }
                break;
            }
            }
            std::uint64_t result;
            if ((rex & 8) != 0) {
                result = rounded >= -9223372036854775808.0L && rounded < 9223372036854775808.0L
                             ? static_cast<std::uint64_t>(static_cast<std::int64_t>(rounded))
                             : 0x8000000000000000ULL;
            } else {
                result = rounded >= -2147483648.0L && rounded <= 2147483647.0L
                             ? static_cast<std::uint64_t>(static_cast<std::int32_t>(rounded))
                             : 0x80000000ULL;
            }
            write_register(decoded.reg, (rex & 8) != 0 ? 64U : 32U, result);
            return;
        }
        if (second == 0x10 || second == 0x11) {
            const auto decoded = decode_rm(rex);
            if (repeat_prefix == 0xf3) {
                if (second == 0x10) {
                    if (decoded.rm.is_register) {
                        // The register form preserves bits 127:32 of the destination.
                        xmm_[decoded.reg][0] = (xmm_[decoded.reg][0] & 0xffffffff00000000ULL) |
                                               (xmm_[decoded.rm.register_index][0] & 0xffffffffULL);
                    } else {
                        // The memory-load form clears bits 127:32 of the destination.
                        xmm_[decoded.reg] = {memory_.read32(decoded.rm.address), 0};
                    }
                } else {
                    const auto destination =
                        decoded.rm.is_register ? decoded.rm.register_index : decoded.rm.address;
                    if (decoded.rm.is_register) {
                        xmm_[destination][0] = (xmm_[destination][0] & 0xffffffff00000000ULL) |
                                               (xmm_[decoded.reg][0] & 0xffffffffULL);
                    } else {
                        memory_.write32(destination, static_cast<std::uint32_t>(
                                                         xmm_[decoded.reg][0] & 0xffffffffULL));
                    }
                }
                return;
            }
            if (repeat_prefix == 0xf2) {
                if (second == 0x10) {
                    if (decoded.rm.is_register) {
                        xmm_[decoded.reg][0] = xmm_[decoded.rm.register_index][0];
                    } else {
                        xmm_[decoded.reg] = {memory_.read64(decoded.rm.address), 0};
                    }
                } else if (decoded.rm.is_register) {
                    xmm_[decoded.rm.register_index][0] = xmm_[decoded.reg][0];
                } else {
                    memory_.write64(decoded.rm.address, xmm_[decoded.reg][0]);
                }
                return;
            }
            if (second == 0x10) {
                if (decoded.rm.is_register) {
                    xmm_[decoded.reg] = xmm_[decoded.rm.register_index];
                } else {
                    xmm_[decoded.reg] = {memory_.read64(decoded.rm.address),
                                         memory_.read64(decoded.rm.address + 8)};
                }
            } else if (decoded.rm.is_register) {
                xmm_[decoded.rm.register_index] = xmm_[decoded.reg];
            } else {
                memory_.write64(decoded.rm.address, xmm_[decoded.reg][0]);
                memory_.write64(decoded.rm.address + 8, xmm_[decoded.reg][1]);
            }
            return;
        }
        if (second == 0x28 || second == 0x29) {
            const auto decoded = decode_rm(rex);
            if (second == 0x28) {
                if (decoded.rm.is_register) {
                    xmm_[decoded.reg] = xmm_[decoded.rm.register_index];
                } else {
                    xmm_[decoded.reg] = {memory_.read64(decoded.rm.address),
                                         memory_.read64(decoded.rm.address + 8)};
                }
            } else if (decoded.rm.is_register) {
                xmm_[decoded.rm.register_index] = xmm_[decoded.reg];
            } else {
                memory_.write64(decoded.rm.address, xmm_[decoded.reg][0]);
                memory_.write64(decoded.rm.address + 8, xmm_[decoded.reg][1]);
            }
            return;
        }
        if (second == 0xef) {
            const auto decoded = decode_rm(rex);
            std::array<std::uint64_t, 2> source{};
            if (decoded.rm.is_register) {
                source = xmm_[decoded.rm.register_index];
            } else {
                source = {memory_.read64(decoded.rm.address),
                          memory_.read64(decoded.rm.address + 8)};
            }
            xmm_[decoded.reg][0] ^= source[0];
            xmm_[decoded.reg][1] ^= source[1];
            return;
        }
        if (second == 0xfc || second == 0xfd || second == 0xfe || second == 0xd4 ||
            second == 0xf8 || second == 0xf9 || second == 0xfa || second == 0xfb) {
            // Packed integer add/subtract: PADDB/W/D/Q (0xFC/FD/FE/D4) and PSUBB/W/D/Q
            // (0xF8/F9/FA/FB), each lane computed independently at its natural width.
            const auto decoded = decode_rm(rex);
            std::array<std::uint64_t, 2> source{};
            if (decoded.rm.is_register) {
                source = xmm_[decoded.rm.register_index];
            } else {
                source = {memory_.read64(decoded.rm.address),
                          memory_.read64(decoded.rm.address + 8)};
            }
            auto &destination = xmm_[decoded.reg];
            const unsigned lane_bits = second == 0xfc || second == 0xf8   ? 8U
                                       : second == 0xfd || second == 0xf9 ? 16U
                                       : second == 0xfe || second == 0xfa ? 32U
                                                                          : 64U;
            const auto subtract = (second & 0xf8) == 0xf8;
            const auto mask = lane_bits == 64 ? ~0ULL : ((1ULL << lane_bits) - 1);
            for (unsigned lane = 0; lane < 128 / lane_bits; ++lane) {
                const auto shift = lane * lane_bits;
                const auto left = (destination[shift / 64] >> (shift % 64)) & mask;
                const auto right = (source[shift / 64] >> (shift % 64)) & mask;
                const auto result = (subtract ? left - right : left + right) & mask;
                destination[shift / 64] =
                    (destination[shift / 64] & ~(mask << (shift % 64))) | (result << (shift % 64));
            }
            return;
        }
        if ((second == 0x6e || second == 0x7e) && operand16) {
            const auto decoded = decode_rm(rex);
            const auto move_width = (rex & 8) != 0 ? 64U : 32U;
            if (second == 0x6e) {
                xmm_[decoded.reg] = {read_operand(decoded.rm, move_width), 0};
            } else {
                write_operand(decoded.rm, move_width, xmm_[decoded.reg][0]);
            }
            return;
        }
        if (second == 0x7e && repeat_prefix == 0xf3) { // MOVQ xmm, xmm/m64
            const auto decoded = decode_rm(rex);
            xmm_[decoded.reg] = {decoded.rm.is_register ? xmm_[decoded.rm.register_index][0]
                                                        : memory_.read64(decoded.rm.address),
                                 0};
            return;
        }
        if (second == 0xd6 && operand16) { // MOVQ xmm/m64, xmm
            const auto decoded = decode_rm(rex);
            if (decoded.rm.is_register) {
                xmm_[decoded.rm.register_index] = {xmm_[decoded.reg][0], 0};
            } else {
                memory_.write64(decoded.rm.address, xmm_[decoded.reg][0]);
            }
            return;
        }
        if ((second == 0x6c || second == 0x6d) && operand16) {
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            xmm_[decoded.reg] = second == 0x6c
                                    ? std::array<std::uint64_t, 2>{destination[0], source[0]}
                                    : std::array<std::uint64_t, 2>{destination[1], source[1]};
            return;
        }
        if (operand16 &&
            ((second >= 0x60 && second <= 0x62) || (second >= 0x68 && second <= 0x6a))) {
            // PUNPCKL/HBW, PUNPCKL/HWD, and PUNPCKL/HDQ interleave lanes
            // from the selected 64-bit half of each operand.
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto destination = xmm_[decoded.reg];
            const bool high = second >= 0x68;
            const unsigned lane_bits = second == 0x60 || second == 0x68   ? 8U
                                       : second == 0x61 || second == 0x69 ? 16U
                                                                          : 32U;
            const auto mask = (1ULL << lane_bits) - 1;
            const unsigned lanes_per_half = 64 / lane_bits;
            std::array<std::uint64_t, 2> result{};
            for (unsigned lane = 0; lane < lanes_per_half; ++lane) {
                const auto input_lane = lane + (high ? lanes_per_half : 0);
                const auto input_shift = (input_lane * lane_bits) % 64;
                const auto input_half = (input_lane * lane_bits) / 64;
                const auto left = (destination[input_half] >> input_shift) & mask;
                const auto right = (source[input_half] >> input_shift) & mask;
                const auto output_bit = lane * lane_bits * 2;
                result[output_bit / 64] |= left << (output_bit % 64);
                result[(output_bit + lane_bits) / 64] |= right << ((output_bit + lane_bits) % 64);
            }
            xmm_[decoded.reg] = result;
            return;
        }
        if (second == 0x70 && (operand16 || repeat_prefix == 0xf2 || repeat_prefix == 0xf3)) {
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            const auto control = fetch8();
            auto result = source;
            if (operand16) { // PSHUFD
                result = {};
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto source_lane = static_cast<unsigned>((control >> (lane * 2)) & 3);
                    const auto value = static_cast<std::uint32_t>(source[source_lane / 2] >>
                                                                  ((source_lane % 2) * 32));
                    result[lane / 2] |= static_cast<std::uint64_t>(value) << ((lane % 2) * 32);
                }
            } else {
                // PSHUFLW/PSHUFHW shuffle one group of four words and preserve the other.
                const unsigned half = repeat_prefix == 0xf2 ? 0U : 1U;
                const auto source_half = source[half];
                result[half] = 0;
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto source_lane = static_cast<unsigned>((control >> (lane * 2)) & 3);
                    const auto value =
                        static_cast<std::uint16_t>(source_half >> (source_lane * 16));
                    result[half] |= static_cast<std::uint64_t>(value) << (lane * 16);
                }
            }
            xmm_[decoded.reg] = result;
            return;
        }
        if ((second == 0x74 || second == 0x75 || second == 0x76) && operand16) {
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            auto &destination = xmm_[decoded.reg];
            const unsigned lane_bits = second == 0x74 ? 8U : (second == 0x75 ? 16U : 32U);
            const auto mask = (1ULL << lane_bits) - 1;
            for (unsigned lane = 0; lane < 128 / lane_bits; ++lane) {
                const auto shift = (lane * lane_bits) % 64;
                const auto half = (lane * lane_bits) / 64;
                const auto equal =
                    ((destination[half] >> shift) & mask) == ((source[half] >> shift) & mask);
                destination[half] =
                    (destination[half] & ~(mask << shift)) | ((equal ? mask : 0) << shift);
            }
            return;
        }
        if (repeat_prefix == 0 && second >= 0x54 && second <= 0x57) {
            // ANDPS/ANDPD, ANDNPS/ANDNPD, ORPS/ORPD, and XORPS/XORPD share the
            // same lane-independent bitwise operation; 66 selects the PD spelling.
            const auto decoded = decode_rm(rex);
            const auto source =
                decoded.rm.is_register
                    ? xmm_[decoded.rm.register_index]
                    : std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                   memory_.read64(decoded.rm.address + 8)};
            auto &destination = xmm_[decoded.reg];
            for (unsigned half = 0; half < 2; ++half) {
                switch (second) {
                case 0x54:
                    destination[half] &= source[half];
                    break;
                case 0x55:
                    destination[half] = ~destination[half] & source[half];
                    break;
                case 0x56:
                    destination[half] |= source[half];
                    break;
                case 0x57:
                    destination[half] ^= source[half];
                    break;
                }
            }
            return;
        }
        if (second == 0xc2) { // CMPPS/CMPSS/CMPPD/CMPSD with an 8-bit predicate
            const auto decoded = decode_rm(rex);
            const auto predicate = fetch8();
            if (predicate > 7) {
                throw Error("unsupported SSE compare predicate");
            }
            // Scalar spellings only read the source operand they architecturally access.
            const auto source = [&]() {
                if (decoded.rm.is_register) {
                    return xmm_[decoded.rm.register_index];
                }
                if (repeat_prefix == 0xf2) {
                    return std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address), 0};
                }
                if (repeat_prefix == 0xf3) {
                    return std::array<std::uint64_t, 2>{memory_.read32(decoded.rm.address), 0};
                }
                return std::array<std::uint64_t, 2>{memory_.read64(decoded.rm.address),
                                                    memory_.read64(decoded.rm.address + 8)};
            }();
            auto &destination = xmm_[decoded.reg];
            const auto compare = [](long double left, long double right, std::uint8_t select) {
                switch (select) {
                case 0: // EQ
                    return left == right;
                case 1: // LT
                    return left < right;
                case 2: // LE
                    return left <= right;
                case 3: // UNORD
                    return std::isnan(left) || std::isnan(right);
                case 4: // NEQ
                    return left != right;
                case 5: // NLT
                    return !(left < right);
                case 6: // NLE
                    return !(left <= right);
                default: // ORD
                    return !std::isnan(left) && !std::isnan(right);
                }
            };
            // Prefix geometry: no prefix is CMPPS (four float lanes), 66 is CMPPD (two double
            // lanes), F3 is scalar single, and F2 is scalar double.
            const auto lane_bits = operand16 || repeat_prefix == 0xf2 ? 64U : 32U;
            const auto lane_count =
                repeat_prefix == 0 ? 4U : (operand16 || repeat_prefix == 0xf2 ? 2U : 1U);
            for (unsigned lane = 0; lane < lane_count; ++lane) {
                const auto shift = lane * lane_bits;
                const auto half = shift / 64;
                const auto offset = shift % 64;
                long double left = 0;
                long double right = 0;
                if (lane_bits == 32) {
                    const auto destination_bits =
                        static_cast<std::uint32_t>((destination[half] >> offset) & 0xffffffffULL);
                    const auto source_bits =
                        static_cast<std::uint32_t>((source[half] >> offset) & 0xffffffffULL);
                    left = std::bit_cast<float>(destination_bits);
                    right = std::bit_cast<float>(source_bits);
                } else {
                    left = std::bit_cast<double>(destination[half]);
                    right = std::bit_cast<double>(source[half]);
                }
                const auto matched = compare(left, right, predicate);
                const std::uint64_t lane_mask = lane_bits == 32 ? 0xffffffffULL : ~0ULL;
                const std::uint64_t replacement = matched ? lane_mask << offset : 0;
                destination[half] = (destination[half] & ~(lane_mask << offset)) | replacement;
            }
            return;
        }
        if (second == 0x50 && repeat_prefix == 0) { // MOVMSKPS/MOVMSKPD
            const auto decoded = decode_rm(rex);
            if (!decoded.rm.is_register) {
                throw Error("MOVMSK requires an XMM register");
            }
            std::uint32_t result = 0;
            const auto &source = xmm_[decoded.rm.register_index];
            if (operand16) {
                result = static_cast<std::uint32_t>((source[0] >> 63) | ((source[1] >> 63) << 1));
            } else {
                for (unsigned lane = 0; lane < 4; ++lane) {
                    const auto sign = (source[lane / 2] >> ((lane % 2) * 32 + 31)) & 1;
                    result |= static_cast<std::uint32_t>(sign) << lane;
                }
            }
            write_register(decoded.reg, 32, result);
            return;
        }
        if (second == 0xd7 && operand16) { // PMOVMSKB
            const auto decoded = decode_rm(rex);
            if (!decoded.rm.is_register) {
                throw Error("PMOVMSKB requires an XMM register");
            }
            std::uint32_t result = 0;
            for (unsigned byte = 0; byte < 16; ++byte) {
                const auto sign =
                    (xmm_[decoded.rm.register_index][byte / 8] >> ((byte % 8) * 8 + 7)) & 1;
                result |= static_cast<std::uint32_t>(sign) << byte;
            }
            write_register(decoded.reg, 32, result);
            return;
        }
        if (second == 0xc5 && operand16) { // PEXTRW xmm source, GPR destination
            const auto decoded = decode_rm(rex);
            if (!decoded.rm.is_register) {
                throw Error("PEXTRW requires an XMM register");
            }
            const auto lane = fetch8() & 7;
            const auto value =
                (xmm_[decoded.rm.register_index][(lane * 16) / 64] >> ((lane * 16) % 64)) & 0xffff;
            write_register(decoded.reg, 32, value);
            return;
        }
        if (second == 0x73 && operand16) {
            const auto decoded = decode_rm(rex);
            if (!decoded.rm.is_register) {
                throw Error("packed byte shift requires an XMM register");
            }
            const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
            const auto count = static_cast<unsigned>(fetch8());
            auto &value = xmm_[decoded.rm.register_index];
            if (group == 3) { // PSRLDQ
                if (count >= 16) {
                    value = {0, 0};
                } else if (count >= 8) {
                    value = {value[1] >> ((count - 8) * 8), 0};
                } else if (count != 0) {
                    value = {(value[0] >> (count * 8)) | (value[1] << ((8 - count) * 8)),
                             value[1] >> (count * 8)};
                }
            } else if (group == 7) { // PSLLDQ
                if (count >= 16) {
                    value = {0, 0};
                } else if (count >= 8) {
                    value = {0, value[0] << ((count - 8) * 8)};
                } else if (count != 0) {
                    value = {value[0] << (count * 8),
                             (value[1] << (count * 8)) | (value[0] >> ((8 - count) * 8))};
                }
            } else {
                throw Error("unsupported 0F 73 instruction group");
            }
            return;
        }
        if (second == 0x6f || second == 0x7f) {
            if (!operand16 && !repeat_prefix) {
                throw Error("unsupported MMX move");
            }
            const auto decoded = decode_rm(rex);
            if (second == 0x6f) {
                if (decoded.rm.is_register) {
                    xmm_[decoded.reg] = xmm_[decoded.rm.register_index];
                } else {
                    xmm_[decoded.reg] = {memory_.read64(decoded.rm.address),
                                         memory_.read64(decoded.rm.address + 8)};
                }
            } else if (decoded.rm.is_register) {
                xmm_[decoded.rm.register_index] = xmm_[decoded.reg];
            } else {
                memory_.write64(decoded.rm.address, xmm_[decoded.reg][0]);
                memory_.write64(decoded.rm.address + 8, xmm_[decoded.reg][1]);
            }
            return;
        }
        if (second >= 0x40 && second <= 0x4f) {
            const auto decoded = decode_rm(rex);
            if (condition(second & 0xf)) {
                write_register(decoded.reg, width, read_operand(decoded.rm, width));
            }
            return;
        }
        if (second >= 0x80 && second <= 0x8f) {
            const auto displacement = static_cast<std::int32_t>(fetch32());
            if (condition(second & 0xf)) {
                rip_ += displacement;
            }
            return;
        }
        if (second >= 0x90 && second <= 0x9f) {
            const auto decoded = decode_rm(rex);
            write_operand(decoded.rm, 8, condition(second & 0xf) ? 1 : 0);
            return;
        }
        if (second == 0x1f) {
            static_cast<void>(decode_rm(rex));
            return;
        }
        if (second == 0x18) {
            // PREFETCH hints do not change architectural state.
            static_cast<void>(decode_rm(rex));
            return;
        }
        if (second == 0xa2) {
            int values[4]{};
            const auto leaf = static_cast<std::uint32_t>(registers_[Rax]);
            const auto subleaf = static_cast<std::uint32_t>(registers_[Rcx]);
            __cpuidex(values, static_cast<int>(leaf), static_cast<int>(subleaf));
            if (leaf == 1) {
                // x86-64 guarantees SSE2, but the optional ECX feature set selects instructions
                // that this interpreter does not implement completely yet (SSE3/4, AES,
                // XSAVE/AVX, RDRAND, and friends). POPCNT is independently advertised.
                values[2] = 1 << 23;
            } else if (leaf == 7 && subleaf == 0) {
                values[1] = 0;
                values[2] = 0;
                values[3] = 0;
            } else if (leaf == 0x80000001U) {
                // ABM bit 5 advertises LZCNT. Do not advertise the rest of the host's optional
                // extended instruction families.
                values[2] = 1 << 5;
            }
            write_register(Rax, 32, static_cast<std::uint32_t>(values[0]));
            write_register(Rbx, 32, static_cast<std::uint32_t>(values[1]));
            write_register(Rcx, 32, static_cast<std::uint32_t>(values[2]));
            write_register(Rdx, 32, static_cast<std::uint32_t>(values[3]));
            return;
        }
        if (second == 0x31) {
            const auto timestamp = __rdtsc();
            write_register(Rax, 32, timestamp);
            write_register(Rdx, 32, timestamp >> 32);
            return;
        }
        if (second >= 0xc8 && second <= 0xcf) {
            const auto destination =
                static_cast<std::uint8_t>((second - 0xc8) + ((rex & 1) != 0 ? 8 : 0));
            if ((rex & 8) != 0) {
                write_register(destination, 64, _byteswap_uint64(registers_[destination]));
            } else {
                write_register(
                    destination, 32,
                    _byteswap_ulong(static_cast<unsigned long>(read_register(destination, 32))));
            }
            return;
        }
        if (second == 0xa4 || second == 0xa5 || second == 0xac || second == 0xad) {
            const bool immediate_count = second == 0xa4 || second == 0xac;
            const bool shift_right = second == 0xac || second == 0xad;
            const auto decoded = decode_rm(rex, immediate_count ? 1U : 0U);
            const auto count_mask = width == 64 ? 0x3fU : 0x1fU;
            const auto count =
                static_cast<unsigned>(immediate_count ? fetch8() : registers_[Rcx]) & count_mask;
            if (count == 0) {
                return;
            }
            const auto destination = read_operand(decoded.rm, width);
            const auto source = read_register(decoded.reg, width);
            const auto old_flags = flags_;
            // Counts larger than the operand width have architecturally undefined results. Keep a
            // deterministic concatenated-shift result without documenting those values as stable.
            const auto effective_count = count > width ? count % width : count;
            std::uint64_t result = source;
            if (effective_count != 0 && effective_count < width) {
                result =
                    shift_right
                        ? (destination >> effective_count) | (source << (width - effective_count))
                        : (destination << effective_count) | (source >> (width - effective_count));
            }
            result &= mask_for(width);
            write_operand(decoded.rm, width, result);
            set_logic_flags(result, width);
            flags_ = (flags_ & ~flag_af) | (old_flags & flag_af);
            if (count <= width) {
                const auto carry_bit = shift_right ? count - 1 : width - count;
                if ((destination & (1ULL << carry_bit)) != 0) {
                    flags_ |= flag_cf;
                }
            } else {
                flags_ = (flags_ & ~flag_cf) | (old_flags & flag_cf);
            }
            if (count == 1) {
                const bool result_sign = (result & (1ULL << (width - 1))) != 0;
                const bool overflow =
                    shift_right ? ((destination & (1ULL << (width - 1))) != 0) != result_sign
                                : result_sign != ((flags_ & flag_cf) != 0);
                if (overflow) {
                    flags_ |= flag_of;
                }
            } else {
                flags_ = (flags_ & ~flag_of) | (old_flags & flag_of);
            }
            return;
        }
        if (second == 0xba) {
            const auto decoded = decode_rm(rex, 1U);
            const auto group = static_cast<std::uint8_t>(decoded.reg & 7);
            if (group < 4) {
                throw Error("unsupported 0F BA instruction group");
            }
            const auto bit = static_cast<unsigned>(fetch8()) & (width - 1);
            const auto bit_mask = 1ULL << bit;
            auto value = read_operand(decoded.rm, width);
            flags_ = (flags_ & ~flag_cf) | ((value & bit_mask) != 0 ? flag_cf : 0);
            if (group == 5) {
                value |= bit_mask;
                write_operand(decoded.rm, width, value);
            } else if (group == 6) {
                value &= ~bit_mask;
                write_operand(decoded.rm, width, value);
            } else if (group == 7) {
                value ^= bit_mask;
                write_operand(decoded.rm, width, value);
            }
            return;
        }
        if (second == 0xa3 || second == 0xab || second == 0xb3 || second == 0xbb) {
            const auto decoded = decode_rm(rex);
            auto target = decoded.rm;
            const auto signed_bit = sign_extend(read_register(decoded.reg, width), width);
            if (!target.is_register) {
                const auto word_offset = signed_bit >= 0
                                             ? signed_bit / static_cast<std::int64_t>(width)
                                             : (signed_bit - static_cast<std::int64_t>(width - 1)) /
                                                   static_cast<std::int64_t>(width);
                target.address += word_offset * static_cast<std::int64_t>(width / 8);
            }
            const auto bit = static_cast<unsigned>(signed_bit) & (width - 1);
            const auto bit_mask = 1ULL << bit;
            auto value = read_operand(target, width);
            flags_ = (flags_ & ~flag_cf) | ((value & bit_mask) != 0 ? flag_cf : 0);
            if (second == 0xab) {
                value |= bit_mask;
                write_operand(target, width, value);
            } else if (second == 0xb3) {
                value &= ~bit_mask;
                write_operand(target, width, value);
            } else if (second == 0xbb) {
                value ^= bit_mask;
                write_operand(target, width, value);
            }
            return;
        }
        if (repeat_prefix == 0xf3 && (second == 0xb8 || second == 0xbc || second == 0xbd)) {
            const auto decoded = decode_rm(rex);
            const auto source = read_operand(decoded.rm, width);
            std::uint64_t result = 0;
            if (second == 0xb8) { // POPCNT
                result = std::popcount(source);
                flags_ &= ~(flag_cf | flag_pf | flag_af | flag_zf | flag_sf | flag_of);
                if (source == 0) {
                    flags_ |= flag_zf;
                }
            } else {
                result =
                    source == 0
                        ? width
                        : (second == 0xbc
                               ? static_cast<unsigned>(std::countr_zero(source))
                               : width - 1 - static_cast<unsigned>(std::bit_width(source) - 1));
                flags_ &= ~(flag_cf | flag_zf);
                if (source == 0) {
                    flags_ |= flag_cf;
                }
                if (result == 0) {
                    flags_ |= flag_zf;
                }
            }
            write_register(decoded.reg, width, result);
            return;
        }
        if (second == 0xbc || second == 0xbd) {
            const auto decoded = decode_rm(rex);
            const auto source = read_operand(decoded.rm, width);
            if (source == 0) {
                flags_ |= flag_zf;
            } else {
                flags_ &= ~flag_zf;
                unsigned index = 0;
                if (second == 0xbc) {
                    index = static_cast<unsigned>(std::countr_zero(source));
                } else {
                    index =
                        width - 1 - static_cast<unsigned>(std::countl_zero(source) - (64 - width));
                }
                write_register(decoded.reg, width, index);
            }
            return;
        }
        if (second == 0xaf) {
            const auto decoded = decode_rm(rex);
            const auto left = sign_extend(read_register(decoded.reg, width), width);
            const auto right = sign_extend(read_operand(decoded.rm, width), width);
            write_register(decoded.reg, width, static_cast<std::uint64_t>(left * right));
            return;
        }
        if (second == 0xb0 || second == 0xb1) {
            const auto decoded = decode_rm(rex);
            const auto actual_width = second == 0xb0 ? 8U : width;
            const auto accumulator = read_register(Rax, actual_width);
            const auto destination = read_operand(decoded.rm, actual_width);
            set_sub_flags(accumulator, destination, accumulator - destination, actual_width);
            if (accumulator == destination) {
                write_operand(
                    decoded.rm, actual_width,
                    read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte));
            } else {
                write_register(Rax, actual_width, destination);
            }
            return;
        }
        if (second == 0xc0 || second == 0xc1) {
            const auto decoded = decode_rm(rex);
            const auto actual_width = second == 0xc0 ? 8U : width;
            const auto destination = read_operand(decoded.rm, actual_width);
            const auto source =
                read_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte);
            const auto result = destination + source;
            write_operand(decoded.rm, actual_width, result);
            write_encoded_register(decoded.reg, actual_width, decoded.reg_high_byte, destination);
            set_add_flags(destination, source, result, actual_width);
            return;
        }
        if (second == 0xb6 || second == 0xb7 || second == 0xbe || second == 0xbf) {
            const auto decoded = decode_rm(rex);
            const auto source_width = (second == 0xb6 || second == 0xbe) ? 8U : 16U;
            auto value = read_operand(decoded.rm, source_width);
            if (second == 0xbe || second == 0xbf) {
                value = static_cast<std::uint64_t>(sign_extend(value, source_width));
            }
            write_register(decoded.reg, width == 64 ? 64 : 32, value);
            return;
        }
        throw Error(unknown_instruction(instruction_address, second));
    }
    default:
        throw Error(unknown_instruction(instruction_address, opcode));
    }
}

} // namespace winemu
