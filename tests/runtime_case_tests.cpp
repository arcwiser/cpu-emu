#include "test_suite.hpp"

#include "winemu/cpu.hpp"
#include "winemu/error.hpp"
#include "winemu/log.hpp"
#include "winemu/memory.hpp"
#include "winemu/pe.hpp"
#include "winemu/runtime.hpp"

#include <chrono>
#include <filesystem>
#include <sstream>
#include <stdexcept>

namespace winemu::tests {

void test_apps() {
    const std::filesystem::path apps(WINEMU_TEST_APPS_DIR);
    {
        winemu::Memory memory;
        const auto image = winemu::PeLoader::load(
            apps / "exit32.exe", memory,
            [](const std::string &, const std::string &, bool) -> std::uint64_t {
                throw std::runtime_error("unexpected PE32 import");
            });
        require(!image.is_64_bit, "PE32 image mode");
        constexpr std::uint64_t stack_base = 0x00800000;
        memory.map(stack_base, 0x1000, winemu::Read | winemu::Write, "PE32 stack");
        memory.write32(stack_base + 0xffc, 0xdeadbeef);
        winemu::Cpu cpu(memory);
        cpu.reset(image.entry, stack_base + 0xffc, false);
        while (cpu.rip() != 0xdeadbeef) {
            cpu.step();
        }
        require(cpu.reg(winemu::Rax) == 42, "PE32 CPU result");
    }
    {
        std::ostringstream output;
        winemu::Runtime runtime(output);
        const auto result = runtime.run(apps / "exit42.exe");
        require(result.exit_code == 42, "exit42 result");
        require(output.str().empty(), "exit42 output");
    }
    {
        std::ostringstream output;
        winemu::Runtime runtime(output);
        const auto result = runtime.run(apps / "sum.exe");
        require(result.exit_code == 55, "sum result");
    }
    {
        std::ostringstream output;
        winemu::Runtime runtime(output);
        const auto result = runtime.run(apps / "critical32.exe");
        require(result.exit_code == 0, "PE32 critical-section contention and recursion");
    }
    {
        std::ostringstream output;
        winemu::Runtime runtime(output);
        bool timed_out = false;
        try {
            static_cast<void>(
                runtime.run(apps / "spin.exe", UINT64_MAX, L"", std::chrono::milliseconds(1)));
        } catch (const winemu::Error &error) {
            timed_out = std::string(error.what()) == "wall-clock time limit exceeded";
        }
        require(timed_out, "wall-clock limit stops a spinning guest");
    }
    {
        std::ostringstream output;
        winemu::Runtime runtime(output);
        const auto result = runtime.run(apps / "hello.exe");
        require(result.exit_code == 0, "hello result");
        require(output.str() == "Hello from an emulated Windows PE app!\r\n", "hello output");
    }
}

void test_logging() {
    using namespace winemu::log;
    set_level(Level::Warn);
    require(!enabled(Level::Info), "info must be filtered at warn level");
    require(enabled(Level::Error), "error must pass at warn level");
    set_level(Level::Trace);
    require(enabled(Level::Trace), "trace must pass at trace level");
    Level parsed = Level::Info;
    require(parse_level("api", parsed) && parsed == Level::Api, "parse api level name");
    require(!parse_level("nope", parsed), "reject unknown level name");
    set_level(Level::Info);
}

void test_paint_selftest() {
    const std::filesystem::path apps(WINEMU_TEST_APPS_DIR);
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(apps / "paint.exe", 100'000'000, L"--selftest");
    require(result.exit_code == 0, "paint selftest exit code");
    require(output.str().find("PAINT SELFTEST PASSED") != std::string::npos,
            "paint selftest output");
}

void test_timer_callback_lifetime() {
    // Paint deliberately leaves a long-lived windowless callback timer and modeless dialog
    // registered. Reusing the Runtime must release both before replacing the guest CPU and memory.
    const std::filesystem::path apps(WINEMU_TEST_APPS_DIR);
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto paint = runtime.run(apps / "paint.exe", 100'000'000, L"--message-selftest");
    require(paint.exit_code == 0, "timer callback guest exit code");
    require(output.str().find("PAINT CALLBACK SELFTEST PASSED") != std::string::npos,
            "timer callback guest output");
    const auto next_guest = runtime.run(apps / "exit42.exe");
    require(next_guest.exit_code == 42, "timer callback teardown before runtime reuse");
}

void test_winrt_activation() {
    // A class with no dedicated adapter must still activate to a guest-owned instance; the
    // emulator must not report success while leaving the ActivateInstance out parameter null.
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/winrt.exe");
    require(result.exit_code == 0, "WinRT activation instance");
}

void test_schedule_chore() {
    // MSVC PPL callbacks are guest addresses. They must re-enter the interpreter rather than be
    // retained by the native thread pool and invoked as host machine code.
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/schedule.exe");
    require(result.exit_code == 0, "MSVC chore callback re-entry");
}

void test_get_error_info() {
    // OLEAUT ordinal imports must not write a native COM pointer into guest memory.
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/errorinfo.exe");
    require(result.exit_code == 0, "guest-safe GetErrorInfo output");
}

void test_property_value() {
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/propertyvalue.exe");
    require(result.exit_code == 0, "PropertyValue UInt32 factory and getter");
}

void test_fail_fast_isolation() {
    // A guest fail-fast is noreturn. It must terminate the guest with the Windows fast-fail
    // status rather than being forwarded natively, which would raise the exception in the host
    // emulator process. The sentinel exit code proves the guest never returned from the call.
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/failfast.exe");
    constexpr std::uint32_t status_stack_buffer_overrun = 0xc0000409U;
    require(result.exit_code == status_stack_buffer_overrun,
            "guest fail-fast terminates only the guest");
}

void test_mime_type_marshaling() {
    // URLMON allocates its result in host memory. The adapter must copy it into checked guest
    // memory rather than exposing that host pointer to interpreted code.
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/mimetype.exe");
    require(result.exit_code == 0, "guest-owned FindMimeFromData output and failures");
}

void test_guest_thread_scheduling() {
    std::ostringstream output;
    winemu::Runtime runtime(output);
    const auto result = runtime.run(WINEMU_TEST_APPS_DIR "/thread.exe");
    require(result.exit_code == 0, "independent CreateThread execution context");
}

void test_guest_thread_fault_diagnostics() {
    std::ostringstream output;
    winemu::Runtime runtime(output);
    bool reported_worker = false;
    try {
        static_cast<void>(runtime.run(WINEMU_TEST_APPS_DIR "/threadfault.exe"));
    } catch (const winemu::Error &error) {
        const std::string message = error.what();
        reported_worker = message.find("guest thread 2") != std::string::npos &&
                          message.find("unmapped memory access at 0x0") != std::string::npos;
    }
    require(reported_worker, "worker fault identifies its guest thread and original failure");
}

} // namespace winemu::tests
