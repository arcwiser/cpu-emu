#include "test_suite.hpp"

#include <exception>
#include <iostream>

int main() {
    using namespace winemu::tests;
    try {
        test_memory();
        test_cpu_loop();
        test_cpu_32bit_mode();
        test_double_shifts();
        test_x87_pop_arithmetic();
        test_x87_sign_operations();
        test_x87_stack_exchange();
        test_x87_double_arithmetic();
        test_x87_square_root();
        test_x87_comparison_status();
        test_x87_rounding();
        test_x87_register_arithmetic();
        test_x87_integer_arithmetic();
        test_x87_integer_store();
        test_x87_fpatan();
        test_packed_float_conversions();
        test_sse_square_roots();
        test_sse_compares();
        test_pextrw();
        test_movlpd_movhpd();
        test_movss_forms();
        test_movmsk();
        test_cvtsd2si();
        test_unpck();
        test_packed_logical_operations();
        test_pshufd();
        test_pshufb();
        test_packed_absolute_values();
        test_bit_count_instructions();
        test_crc32_instruction();
        test_movbe_instruction();
        test_extended_ssse3();
        test_sse3_float_operations();
        test_sign_extend_accumulator();
        test_apps();
        test_logging();
        test_paint_selftest();
        test_timer_callback_lifetime();
        test_winrt_activation();
        test_schedule_chore();
        test_get_error_info();
        test_property_value();
        test_fail_fast_isolation();
        test_mime_type_marshaling();
        test_guest_thread_scheduling();
        test_guest_thread_fault_diagnostics();
        std::cout << "all tests passed\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "test failure: " << error.what() << '\n';
        return 1;
    }
}
