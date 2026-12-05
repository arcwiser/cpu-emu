#include "guest_fixture_builders.hpp"

#include "pe_fixture_writer.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace cpuemu::fixtures {

namespace {

void append32(std::vector<std::uint8_t> &code, std::uint32_t value) {
    for (unsigned index = 0; index < 4; ++index) {
        code.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
    }
}

} // namespace

void make_hello(const std::filesystem::path &path) {
    constexpr std::uint32_t message_rva = 0x1080;
    constexpr std::uint32_t imports_rva = 0x1100;
    constexpr std::uint32_t dll_rva = 0x1140;
    constexpr std::uint32_t int_rva = 0x1160;
    constexpr std::uint32_t iat_rva = 0x1190;
    constexpr std::uint32_t names_rva = 0x11c0;
    const std::string message = "Hello from an emulated Windows PE app!\r\n";
    const std::vector<std::string> imports{"GetStdHandle", "WriteFile", "ExitProcess"};
    std::vector<std::uint8_t> section(0x400);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };
    emit({0x48, 0x83, 0xec, 0x38});
    emit({0xb9, 0xf5, 0xff, 0xff, 0xff});
    emit_rip_relative({0xff, 0x15}, iat_rva);
    emit({0x48, 0x89, 0xc1});
    emit_rip_relative({0x48, 0x8d, 0x15}, message_rva);
    emit({0x41, 0xb8});
    append32(code, static_cast<std::uint32_t>(message.size()));
    emit({0x4c, 0x8d, 0x4c, 0x24, 0x30});
    emit({0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0});
    emit_rip_relative({0xff, 0x15}, iat_rva + 8);
    emit({0x31, 0xc9});
    emit_rip_relative({0xff, 0x15}, iat_rva + 16);
    emit({0x48, 0x83, 0xc4, 0x38, 0xc3});
    std::copy(code.begin(), code.end(), section.begin());
    std::copy(message.begin(), message.end(), section.begin() + (message_rva - section_rva));

    const auto section_offset = [](std::uint32_t rva) { return rva - section_rva; };
    put32(section, section_offset(imports_rva), int_rva);
    put32(section, section_offset(imports_rva) + 12, dll_rva);
    put32(section, section_offset(imports_rva) + 16, iat_rva);
    const std::string dll = "KERNEL32.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + section_offset(dll_rva));

    auto current_name_rva = names_rva;
    for (std::size_t index = 0; index < imports.size(); ++index) {
        put64(section, section_offset(int_rva) + index * 8, current_name_rva);
        put64(section, section_offset(iat_rva) + index * 8, current_name_rva);
        const auto destination = section.begin() + section_offset(current_name_rva) + 2;
        std::copy(imports[index].begin(), imports[index].end(), destination);
        current_name_rva += align_up(static_cast<std::uint32_t>(imports[index].size() + 3), 2);
    }
    write_pe(path, section, imports_rva, 40, iat_rva, 32);
}

// Builds a guest that activates a WinRT class with no dedicated adapter and then calls
// IActivationFactory::ActivateInstance. The emulator must hand back a guest-owned instance
// instead of reporting success with an untouched out parameter.
void make_winrt_activation(const std::filesystem::path &path) {
    constexpr std::uint32_t class_name_rva = 0x1080;
    constexpr std::uint32_t chars_rva = 0x10e0;
    constexpr std::uint32_t hstring_rva = 0x10c0;
    constexpr std::uint32_t iid_rva = 0x1100;
    constexpr std::uint32_t factory_rva = 0x1120;
    constexpr std::uint32_t instance_rva = 0x1128;
    constexpr std::uint32_t imports_rva = 0x1140;
    constexpr std::uint32_t dll_rva = 0x1180;
    constexpr std::uint32_t int_rva = 0x11a0;
    constexpr std::uint32_t iat_rva = 0x11c0;
    constexpr std::uint32_t names_rva = 0x11f0;
    const std::u16string class_name = u"CPUEmu.Test";
    constexpr std::uint32_t fail_offset = 103;

    std::vector<std::uint8_t> section(0x400);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };
    const auto emit_jump = [&](std::uint8_t opcode, std::uint32_t at) {
        emit({0x0f, opcode});
        append32(code, fail_offset - (at + 6));
    };

    emit({0x48, 0x83, 0xec, 0x28});                      // sub rsp, 0x28
    emit_rip_relative({0x48, 0x8d, 0x0d}, hstring_rva);  // lea rcx, [class handle]
    emit_rip_relative({0x48, 0x8d, 0x15}, iid_rva);      // lea rdx, [IActivationFactory]
    emit_rip_relative({0x4c, 0x8d, 0x05}, factory_rva);  // lea r8, [&factory]
    emit_rip_relative({0xff, 0x15}, iat_rva);            // call RoGetActivationFactory
    emit({0x85, 0xc0});                                  // test eax, eax
    emit_jump(0x85, 33);                                 // jne fail
    emit_rip_relative({0x48, 0x8b, 0x0d}, factory_rva);  // mov rcx, [factory]
    emit({0x48, 0x85, 0xc9});                            // test rcx, rcx
    emit_jump(0x84, 49);                                 // je fail
    emit_rip_relative({0x48, 0x8d, 0x15}, instance_rva); // lea rdx, [&instance]
    emit({0x48, 0x8b, 0x01});                            // mov rax, [rcx]
    emit({0x48, 0x8b, 0x40, 0x30});                      // mov rax, [rax+0x30] slot 6
    emit({0xff, 0xd0});                                  // call rax
    emit({0x85, 0xc0});                                  // test eax, eax
    emit_jump(0x85, 74);                                 // jne fail
    emit_rip_relative({0x48, 0x8b, 0x05}, instance_rva); // mov rax, [instance]
    emit({0x48, 0x85, 0xc0});                            // test rax, rax
    emit_jump(0x84, 90);                                 // je fail
    emit({0x31, 0xc0});                                  // xor eax, eax
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});                // add rsp, 0x28; ret
    emit({0xb8, 0x01, 0x00, 0x00, 0x00});                // fail: mov eax, 1
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});                // add rsp, 0x28; ret
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    for (std::size_t index = 0; index < class_name.size(); ++index) {
        put16(section, offset(chars_rva) + index * 2, class_name[index]);
    }
    put16(section, offset(chars_rva) + class_name.size() * 2, 0);
    put32(section, offset(hstring_rva) + 4, static_cast<std::uint32_t>(class_name.size()));
    put64(section, offset(hstring_rva) + 16, image_base + chars_rva);
    put32(section, offset(hstring_rva) + 24, 1);
    put32(section, offset(iid_rva), 0x35);
    section[offset(iid_rva) + 8] = 0xc0;
    section[offset(iid_rva) + 15] = 0x46;

    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "combase.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::string import = "RoGetActivationFactory";
    put64(section, offset(int_rva), names_rva);
    put64(section, offset(iat_rva), names_rva);
    std::copy(import.begin(), import.end(), section.begin() + offset(names_rva) + 2);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

// Builds a guest that schedules an MSVC PPL chore. The callback increments guest memory, proving
// that CPUEmu re-entered the interpreter instead of handing a guest address to the host thread
// pool.
void make_schedule_chore(const std::filesystem::path &path) {
    constexpr std::uint32_t callback_rva = 0x1080;
    constexpr std::uint32_t chore_rva = 0x10a0;
    constexpr std::uint32_t callback_value_rva = 0x10c0;
    constexpr std::uint32_t imports_rva = 0x1100;
    constexpr std::uint32_t dll_rva = 0x1140;
    constexpr std::uint32_t int_rva = 0x1160;
    constexpr std::uint32_t iat_rva = 0x1170;
    constexpr std::uint32_t name_rva = 0x1180;

    std::vector<std::uint8_t> section(0x400);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };

    emit({0x48, 0x83, 0xec, 0x28});                      // sub rsp, 0x28
    emit_rip_relative({0x48, 0x8d, 0x0d}, chore_rva);    // lea rcx, [chore]
    emit_rip_relative({0xff, 0x15}, iat_rva);            // call _Schedule_chore
    emit({0x85, 0xc0, 0x75, 0x12});                      // test eax,eax; jne fail
    emit_rip_relative({0x8b, 0x05}, callback_value_rva); // mov eax, [callback value]
    emit({0x83, 0xf8, 0x01, 0x75, 0x07});                // cmp eax,1; jne fail
    emit({0x31, 0xc0});                                  // xor eax,eax
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});                // add rsp,0x28; ret
    emit({0xb8, 0x01, 0x00, 0x00, 0x00});                // fail: mov eax,1
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});                // add rsp,0x28; ret
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    const std::initializer_list<std::uint8_t> callback{0x83, 0x01, 0x01, 0xc3};
    std::copy(callback.begin(), callback.end(), section.begin() + offset(callback_rva));
    put64(section, offset(chore_rva) + 8, image_base + callback_rva);
    put64(section, offset(chore_rva) + 16, image_base + callback_value_rva);

    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "MSVCP140.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::string import =
        "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z";
    put64(section, offset(int_rva), name_rva);
    put64(section, offset(iat_rva), name_rva);
    std::copy(import.begin(), import.end(), section.begin() + offset(name_rva) + 2);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

// Builds a guest whose independently scheduled worker suspends on an event while the main thread
// continues, signals it, and observes the worker's shared-memory write.
void make_guest_thread(const std::filesystem::path &path, const bool fault_worker) {
    constexpr std::uint32_t worker_rva = 0x1180;
    constexpr std::uint32_t shared_rva = 0x11e0;
    constexpr std::uint32_t thread_id_rva = 0x11e4;
    constexpr std::uint32_t event_rva = 0x11e8;
    constexpr std::uint32_t imports_rva = 0x1200;
    constexpr std::uint32_t dll_rva = 0x1240;
    constexpr std::uint32_t int_rva = 0x1260;
    constexpr std::uint32_t iat_rva = 0x1290;
    constexpr std::array<std::uint32_t, 5> name_rvas{0x12c0, 0x12e0, 0x1300, 0x1310, 0x1330};

    std::vector<std::uint8_t> section(0x500);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };
    const auto emit_near_jump = [&](std::initializer_list<std::uint8_t> opcode) {
        code.insert(code.end(), opcode.begin(), opcode.end());
        const auto displacement = code.size();
        append32(code, 0);
        return displacement;
    };
    const auto patch_jump = [&](std::size_t displacement, std::size_t target) {
        const auto relative =
            static_cast<std::int32_t>(target) - static_cast<std::int32_t>(displacement + 4);
        put32(code, displacement, static_cast<std::uint32_t>(relative));
    };

    emit({0x48, 0x83, 0xec, 0x38});                   // sub rsp,0x38
    emit({0x31, 0xc9, 0x31, 0xd2, 0x45, 0x31, 0xc0}); // null attrs/name, flags=0
    emit({0x41, 0xb9, 0x03, 0x00, 0x1f, 0x00});       // EVENT_ALL_ACCESS
    emit_rip_relative({0xff, 0x15}, iat_rva);         // call CreateEventExW
    emit({0x48, 0x85, 0xc0});                         // test rax,rax
    const auto event_failed = emit_near_jump({0x0f, 0x84});
    emit_rip_relative({0x48, 0x89, 0x05}, event_rva);     // mov [event],rax
    emit({0x31, 0xc9, 0x31, 0xd2});                       // xor ecx,ecx; xor edx,edx
    emit_rip_relative({0x4c, 0x8d, 0x05}, worker_rva);    // lea r8,[worker]
    emit_rip_relative({0x4c, 0x8d, 0x0d}, shared_rva);    // lea r9,[shared]
    emit({0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0});           // flags = 0
    emit_rip_relative({0x48, 0x8d, 0x05}, thread_id_rva); // lea rax,[thread id]
    emit({0x48, 0x89, 0x44, 0x24, 0x28});                 // thread-id output
    emit_rip_relative({0xff, 0x15}, iat_rva + 8);         // call CreateThread
    emit({0x48, 0x85, 0xc0});                             // test rax,rax
    const auto create_failed = emit_near_jump({0x0f, 0x84});
    emit({0xb9, 0x00, 0x08, 0x00, 0x00}); // mov ecx,2048
    const auto pre_signal_spin = code.size();
    emit({0xff, 0xc9}); // dec ecx
    const auto keep_pre_signal_spinning = emit_near_jump({0x0f, 0x85});
    emit_rip_relative({0x48, 0x8b, 0x0d}, event_rva); // mov rcx,[event]
    emit_rip_relative({0xff, 0x15}, iat_rva + 16);    // call SetEvent
    emit({0x85, 0xc0});                               // test eax,eax
    const auto signal_failed = emit_near_jump({0x0f, 0x84});
    emit({0xb9, 0x00, 0x00, 0x01, 0x00}); // mov ecx,65536
    const auto wait_for_sleep = code.size();
    emit({0x83, 0x3d}); // cmp [shared],1
    append32(code, shared_rva - (section_rva + static_cast<std::uint32_t>(code.size()) + 4 + 1));
    emit({0x01});
    const auto worker_sleeping = emit_near_jump({0x0f, 0x84});
    emit({0xff, 0xc9}); // dec ecx
    const auto keep_waiting_for_sleep = emit_near_jump({0x0f, 0x85});
    const auto sleep_wait_failed = emit_near_jump({0xe9});
    const auto observed_sleep = code.size();
    emit({0xc7, 0x05}); // mov dword ptr [shared],2
    append32(code, shared_rva - (section_rva + static_cast<std::uint32_t>(code.size()) + 4 + 4));
    emit({0x02, 0x00, 0x00, 0x00});
    emit({0xb9, 0x00, 0x00, 0x01, 0x00}); // mov ecx,65536
    const auto spin = code.size();
    emit({0x81, 0x3d}); // cmp [shared],0x1234
    append32(code, shared_rva - (section_rva + static_cast<std::uint32_t>(code.size()) + 4 + 4));
    emit({0x34, 0x12, 0x00, 0x00});
    const auto shared_written = emit_near_jump({0x0f, 0x84});
    emit({0xb9, 0x01, 0x00, 0x00, 0x00});          // mov ecx,1
    emit_rip_relative({0xff, 0x15}, iat_rva + 32); // call Sleep
    const auto keep_spinning = emit_near_jump({0xe9});
    const auto fail = code.size();
    emit({0xb8, 0x01, 0x00, 0x00, 0x00}); // mov eax,1
    const auto finish = emit_near_jump({0xe9});
    const auto success = code.size();
    emit({0x83, 0x3d}); // cmp [thread id],2
    append32(code, thread_id_rva - (section_rva + static_cast<std::uint32_t>(code.size()) + 4 + 1));
    emit({0x02});
    const auto wrong_id = emit_near_jump({0x0f, 0x85});
    emit({0x31, 0xc0}); // xor eax,eax
    const auto epilogue = code.size();
    emit({0x48, 0x83, 0xc4, 0x38, 0xc3}); // add rsp,0x38; ret
    patch_jump(create_failed, fail);
    patch_jump(event_failed, fail);
    patch_jump(keep_pre_signal_spinning, pre_signal_spin);
    patch_jump(signal_failed, fail);
    patch_jump(worker_sleeping, observed_sleep);
    patch_jump(keep_waiting_for_sleep, wait_for_sleep);
    patch_jump(sleep_wait_failed, fail);
    patch_jump(shared_written, success);
    patch_jump(keep_spinning, spin);
    patch_jump(finish, epilogue);
    patch_jump(wrong_id, fail);
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    std::vector<std::uint8_t> worker;
    worker.insert(worker.end(), {0x53});                   // push rbx
    worker.insert(worker.end(), {0x48, 0x83, 0xec, 0x20}); // sub rsp,0x20
    worker.insert(worker.end(), {0x48, 0x89, 0xcb});       // mov rbx,rcx
    worker.insert(worker.end(), {0x48, 0x8b, 0x0d});       // mov rcx,[event]
    append32(worker, event_rva - (worker_rva + static_cast<std::uint32_t>(worker.size()) + 4));
    worker.insert(worker.end(), {0xba, 0xff, 0xff, 0xff, 0xff}); // mov edx,INFINITE
    worker.insert(worker.end(), {0xff, 0x15});                   // call WaitForSingleObject
    append32(worker, iat_rva + 24 - (worker_rva + static_cast<std::uint32_t>(worker.size()) + 4));
    worker.insert(worker.end(), {0x85, 0xc0}); // test eax,eax
    worker.insert(worker.end(), {0x0f, 0x85}); // jne failure
    const auto wait_failure = worker.size();
    append32(worker, 0);
    if (fault_worker) {
        worker.insert(worker.end(), {0x31, 0xc0});       // xor eax,eax
        worker.insert(worker.end(), {0x48, 0x8b, 0x00}); // mov rax,[rax]
    }
    worker.insert(worker.end(), {0xc7, 0x03, 0x01, 0, 0, 0}); // mov [rbx],1
    worker.insert(worker.end(), {0xb9, 0x32, 0, 0, 0});       // mov ecx,50
    worker.insert(worker.end(), {0xff, 0x15});                // call Sleep
    append32(worker, iat_rva + 32 - (worker_rva + static_cast<std::uint32_t>(worker.size()) + 4));
    worker.insert(worker.end(), {0x83, 0x3b, 0x02}); // cmp dword ptr [rbx],2
    worker.insert(worker.end(), {0x0f, 0x85});       // jne failure
    const auto progress_failure = worker.size();
    append32(worker, 0);
    worker.insert(worker.end(), {0xc7, 0x03, 0x34, 0x12, 0, 0}); // mov [rbx],0x1234
    worker.insert(worker.end(), {0xb8, 0x07, 0x00, 0x00, 0x00}); // mov eax,7
    worker.insert(worker.end(), {0xe9});                         // jmp epilogue
    const auto success_finish = worker.size();
    append32(worker, 0);
    const auto worker_failure = worker.size();
    worker.insert(worker.end(), {0xb8, 0x01, 0x00, 0x00, 0x00}); // mov eax,1
    const auto worker_epilogue = worker.size();
    worker.insert(worker.end(), {0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3}); // epilogue
    put32(worker, wait_failure, static_cast<std::uint32_t>(worker_failure - (wait_failure + 4)));
    put32(worker, progress_failure,
          static_cast<std::uint32_t>(worker_failure - (progress_failure + 4)));
    put32(worker, success_finish,
          static_cast<std::uint32_t>(worker_epilogue - (success_finish + 4)));
    std::copy(worker.begin(), worker.end(), section.begin() + offset(worker_rva));
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "KERNEL32.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::array<std::string, 5> imports{"CreateEventExW", "CreateThread", "SetEvent",
                                             "WaitForSingleObject", "Sleep"};
    for (std::size_t index = 0; index < imports.size(); ++index) {
        put64(section, offset(int_rva) + index * 8, name_rvas[index]);
        put64(section, offset(iat_rva) + index * 8, name_rvas[index]);
        std::copy(imports[index].begin(), imports[index].end(),
                  section.begin() + offset(name_rvas[index]) + 2);
    }
    write_pe(path, section, imports_rva, 40, iat_rva, 48);
}

// Builds a PE32 guest whose main thread recursively owns a critical section while a worker
// contends for it. The worker must remain blocked until the final leave, then acquire the section
// and publish its result before the main thread's join completes.
void make_guest_critical_section32(const std::filesystem::path &path) {
    constexpr std::uint32_t image_base32 = 0x00400000;
    constexpr std::uint32_t worker_rva = 0x1180;
    constexpr std::uint32_t critical_section_rva = 0x11c0;
    constexpr std::uint32_t worker_started_rva = 0x11d8;
    constexpr std::uint32_t protected_value_rva = 0x11dc;
    constexpr std::uint32_t thread_id_rva = 0x11e0;
    constexpr std::uint32_t thread_handle_rva = 0x11e4;
    constexpr std::uint32_t imports_rva = 0x1200;
    constexpr std::uint32_t dll_rva = 0x1240;
    constexpr std::uint32_t int_rva = 0x1260;
    constexpr std::uint32_t iat_rva = 0x1284;
    constexpr std::array<std::uint32_t, 8> name_rvas{
        0x12a8, 0x12d0, 0x12f0, 0x1310, 0x1330, 0x1340, 0x1360, 0x1380,
    };
    const auto absolute = [](const std::uint32_t rva) { return image_base32 + rva; };

    std::vector<std::uint8_t> section(0x500);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> bytes) {
        code.insert(code.end(), bytes.begin(), bytes.end());
    };
    const auto emit32 = [&](const std::uint32_t value) { append32(code, value); };
    const auto call_iat = [&](const std::uint32_t index) {
        emit({0xff, 0x15});
        emit32(absolute(iat_rva + index * 4));
    };
    const auto branch = [&](std::initializer_list<std::uint8_t> opcode) {
        emit(opcode);
        const auto displacement = code.size();
        emit32(0);
        return displacement;
    };
    const auto patch = [&](const std::size_t displacement, const std::size_t target) {
        put32(code, displacement,
              static_cast<std::uint32_t>(static_cast<std::int32_t>(target) -
                                         static_cast<std::int32_t>(displacement + 4)));
    };

    emit({0x55, 0x8b, 0xec}); // push ebp; mov ebp,esp
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(0); // InitializeCriticalSection
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(1); // EnterCriticalSection
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(1); // recursive EnterCriticalSection
    emit({0x68});
    emit32(absolute(thread_id_rva));
    emit({0x6a, 0x00, 0x68});
    emit32(absolute(critical_section_rva));
    emit({0x68});
    emit32(absolute(worker_rva));
    emit({0x6a, 0x00, 0x6a, 0x00});
    call_iat(3); // CreateThread
    emit({0x85, 0xc0});
    const auto create_failed = branch({0x0f, 0x84});
    emit({0xa3});
    emit32(absolute(thread_handle_rva));
    emit({0x6a, 0x01});
    call_iat(4); // Sleep
    emit({0x83, 0x3d});
    emit32(absolute(worker_started_rva));
    emit({0x01});
    const auto worker_not_started = branch({0x0f, 0x85});
    emit({0x83, 0x3d});
    emit32(absolute(protected_value_rva));
    emit({0x00});
    const auto worker_entered_early = branch({0x0f, 0x85});
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(2); // first LeaveCriticalSection
    emit({0x6a, 0x01});
    call_iat(4); // Sleep
    emit({0x83, 0x3d});
    emit32(absolute(protected_value_rva));
    emit({0x00});
    const auto recursion_lost = branch({0x0f, 0x85});
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(2); // final LeaveCriticalSection
    emit({0x68, 0xff, 0xff, 0xff, 0xff, 0xff, 0x35});
    emit32(absolute(thread_handle_rva));
    call_iat(5); // WaitForSingleObject
    emit({0x85, 0xc0});
    const auto wait_failed = branch({0x0f, 0x85});
    emit({0x83, 0x3d});
    emit32(absolute(protected_value_rva));
    emit({0x01});
    const auto worker_did_not_enter = branch({0x0f, 0x85});
    emit({0xff, 0x35});
    emit32(absolute(thread_handle_rva));
    call_iat(6); // CloseHandle
    emit({0x68});
    emit32(absolute(critical_section_rva));
    call_iat(7); // DeleteCriticalSection
    emit({0x31, 0xc0});
    const auto success = branch({0xe9});
    const auto failure = code.size();
    emit({0xb8, 0x01, 0x00, 0x00, 0x00});
    const auto finish = code.size();
    emit({0x8b, 0xe5, 0x5d, 0xc3});
    patch(create_failed, failure);
    patch(worker_not_started, failure);
    patch(worker_entered_early, failure);
    patch(recursion_lost, failure);
    patch(wait_failed, failure);
    patch(worker_did_not_enter, failure);
    patch(success, finish);
    std::copy(code.begin(), code.end(), section.begin());

    std::vector<std::uint8_t> worker;
    worker.insert(worker.end(), {0x53, 0x8b, 0x5c, 0x24, 0x08}); // push ebx; mov ebx,[esp+8]
    worker.insert(worker.end(), {0xc7, 0x05});
    append32(worker, absolute(worker_started_rva));
    worker.insert(worker.end(), {0x01, 0x00, 0x00, 0x00});
    worker.insert(worker.end(), {0x53, 0xff, 0x15});
    append32(worker, absolute(iat_rva + 4)); // EnterCriticalSection
    worker.insert(worker.end(), {0xc7, 0x05});
    append32(worker, absolute(protected_value_rva));
    worker.insert(worker.end(), {0x01, 0x00, 0x00, 0x00});
    worker.insert(worker.end(), {0x53, 0xff, 0x15});
    append32(worker, absolute(iat_rva + 8)); // LeaveCriticalSection
    worker.insert(worker.end(), {0x31, 0xc0, 0x5b, 0xc2, 0x04, 0x00});
    std::copy(worker.begin(), worker.end(),
              section.begin() + static_cast<std::ptrdiff_t>(worker_rva - section_rva));

    const auto offset = [](const std::uint32_t rva) { return rva - section_rva; };
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "KERNEL32.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::array<std::string, 8> imports{
        "InitializeCriticalSection",
        "EnterCriticalSection",
        "LeaveCriticalSection",
        "CreateThread",
        "Sleep",
        "WaitForSingleObject",
        "CloseHandle",
        "DeleteCriticalSection",
    };
    for (std::size_t index = 0; index < imports.size(); ++index) {
        put32(section, offset(int_rva) + index * 4, name_rvas[index]);
        put32(section, offset(iat_rva) + index * 4, name_rvas[index]);
        std::copy(imports[index].begin(), imports[index].end(),
                  section.begin() + offset(name_rvas[index]) + 2);
    }
    write_pe32(path, section, imports_rva, 40, iat_rva, 36);
}

// Imports GetErrorInfo by its documented OLEAUT32 ordinal and verifies that the no-error result
// clears the guest output pointer instead of exposing a native COM object.
void make_get_error_info(const std::filesystem::path &path) {
    constexpr std::uint32_t output_rva = 0x1080;
    constexpr std::uint32_t imports_rva = 0x1100;
    constexpr std::uint32_t dll_rva = 0x1140;
    constexpr std::uint32_t int_rva = 0x1160;
    constexpr std::uint32_t iat_rva = 0x1170;

    std::vector<std::uint8_t> section(0x300);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };

    emit({0x48, 0x83, 0xec, 0x28});                    // sub rsp, 0x28
    emit({0x31, 0xc9});                                // xor ecx, ecx
    emit_rip_relative({0x48, 0x8d, 0x15}, output_rva); // lea rdx, [output]
    emit_rip_relative({0xff, 0x15}, iat_rva);          // call GetErrorInfo
    emit({0x83, 0xf8, 0x01, 0x75, 0x13});              // cmp eax,1; jne fail
    emit_rip_relative({0x48, 0x8b, 0x05}, output_rva); // mov rax, [output]
    emit({0x48, 0x85, 0xc0, 0x75, 0x07});              // test rax,rax; jne fail
    emit({0x31, 0xc0});                                // xor eax,eax
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});              // add rsp,0x28; ret
    emit({0xb8, 0x01, 0x00, 0x00, 0x00});              // fail: mov eax,1
    emit({0x48, 0x83, 0xc4, 0x28, 0xc3});              // add rsp,0x28; ret
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    put64(section, offset(output_rva), 0x12345678);
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "OLEAUT32.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    constexpr std::uint64_t ordinal_import = 0x8000000000000000ULL | 200;
    put64(section, offset(int_rva), ordinal_import);
    put64(section, offset(iat_rva), ordinal_import);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

// Creates a UInt32 through Windows.Foundation.PropertyValue and reads it back through
// IPropertyValue, covering both the factory slot and the per-object scalar state.
void make_property_value(const std::filesystem::path &path) {
    constexpr std::uint32_t hstring_rva = 0x1100;
    constexpr std::uint32_t chars_rva = 0x1120;
    constexpr std::uint32_t iid_rva = 0x1180;
    constexpr std::uint32_t factory_rva = 0x11a0;
    constexpr std::uint32_t value_rva = 0x11a8;
    constexpr std::uint32_t output_rva = 0x11b0;
    constexpr std::uint32_t imports_rva = 0x11c0;
    constexpr std::uint32_t dll_rva = 0x1200;
    constexpr std::uint32_t int_rva = 0x1220;
    constexpr std::uint32_t iat_rva = 0x1230;
    constexpr std::uint32_t name_rva = 0x1240;
    const std::u16string class_name = u"Windows.Foundation.PropertyValue";

    std::vector<std::uint8_t> section(0x500);
    std::vector<std::uint8_t> code;
    std::vector<std::size_t> failure_jumps;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };
    const auto emit_failure_jump = [&](bool equal = false) {
        failure_jumps.push_back(code.size());
        emit({0x0f, static_cast<std::uint8_t>(equal ? 0x84 : 0x85), 0, 0, 0, 0});
    };

    emit({0x48, 0x83, 0xec, 0x28});                     // sub rsp,0x28
    emit_rip_relative({0x48, 0x8d, 0x0d}, hstring_rva); // lea rcx,[class]
    emit_rip_relative({0x48, 0x8d, 0x15}, iid_rva);     // lea rdx,[iid]
    emit_rip_relative({0x4c, 0x8d, 0x05}, factory_rva); // lea r8,[factory]
    emit_rip_relative({0xff, 0x15}, iat_rva);           // call RoGetActivationFactory
    emit({0x85, 0xc0});
    emit_failure_jump();
    emit_rip_relative({0x48, 0x8b, 0x0d}, factory_rva); // mov rcx,[factory]
    emit({0x48, 0x85, 0xc9});
    emit_failure_jump(true);                          // je fail
    emit({0xba, 0x03, 0, 0, 0});                      // mov edx,3
    emit_rip_relative({0x4c, 0x8d, 0x05}, value_rva); // lea r8,[value]
    emit({0x48, 0x8b, 0x01, 0xff, 0x50, 0x58});       // call vtable slot 11
    emit({0x85, 0xc0});
    emit_failure_jump();
    emit_rip_relative({0x48, 0x8b, 0x0d}, value_rva);  // mov rcx,[value]
    emit_rip_relative({0x48, 0x8d, 0x15}, output_rva); // lea rdx,[output]
    emit({0x48, 0x8b, 0x01, 0xff, 0x50, 0x60});        // call vtable slot 12
    emit({0x85, 0xc0});
    emit_failure_jump();
    emit_rip_relative({0x8b, 0x05}, output_rva); // mov eax,[output]
    emit({0x83, 0xf8, 0x03});                    // cmp eax,3
    emit_failure_jump();
    emit({0x31, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3}); // return 0
    const auto failure_offset = static_cast<std::uint32_t>(code.size());
    emit({0xb8, 0x01, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3}); // return 1
    for (const auto jump : failure_jumps) {
        put32(code, jump + 2, failure_offset - static_cast<std::uint32_t>(jump + 6));
    }
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    for (std::size_t index = 0; index < class_name.size(); ++index) {
        put16(section, offset(chars_rva) + index * 2, class_name[index]);
    }
    put32(section, offset(hstring_rva) + 4, static_cast<std::uint32_t>(class_name.size()));
    put64(section, offset(hstring_rva) + 16, image_base + chars_rva);
    put32(section, offset(hstring_rva) + 24, 1);
    put32(section, offset(iid_rva), 0x35);
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "combase.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::string import = "RoGetActivationFactory";
    put64(section, offset(int_rva), name_rva);
    put64(section, offset(iat_rva), name_rva);
    std::copy(import.begin(), import.end(), section.begin() + offset(name_rva) + 2);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

// Calls the UCRT noreturn fail-fast entry point. The guest must terminate with the Windows
// fail-fast status instead of the emulator raising that exception in the host process.
void make_fail_fast(const std::filesystem::path &path) {
    constexpr std::uint32_t imports_rva = 0x1100;
    constexpr std::uint32_t dll_rva = 0x1140;
    constexpr std::uint32_t int_rva = 0x1180;
    constexpr std::uint32_t iat_rva = 0x1190;
    constexpr std::uint32_t names_rva = 0x11a0;

    std::vector<std::uint8_t> section(0x300);
    std::vector<std::uint8_t> code;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };

    emit({0x48, 0x83, 0xec, 0x38}); // sub rsp, 0x38 (shadow space plus reserved argument)
    emit({0x31, 0xc9});             // xor ecx, ecx (expression)
    emit({0x31, 0xd2});             // xor edx, edx (function name)
    emit({0x45, 0x31, 0xc0});       // xor r8d, r8d (file name)
    emit({0x45, 0x31, 0xc9});       // xor r9d, r9d (line number)
    emit({0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0}); // mov qword [rsp+0x20], 0 (reserved)
    emit_rip_relative({0xff, 0x15}, iat_rva);         // call _invoke_watson (noreturn)
    emit({0xb8, 0x7f, 0, 0, 0});                      // unreached sentinel exit code
    emit({0x48, 0x83, 0xc4, 0x38, 0xc3});             // add rsp, 0x38; ret
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "api-ms-win-crt-runtime-l1-1-0.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::string import = "_invoke_watson";
    put64(section, offset(int_rva), names_rva);
    put64(section, offset(iat_rva), names_rva);
    std::copy(import.begin(), import.end(), section.begin() + offset(names_rva) + 2);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

// Exercises FindMimeFromData without allowing URLMON's host allocation to cross into guest
// memory. It verifies a successful, readable output, a native classification failure, and an
// invalid null output parameter.
void make_mime_type(const std::filesystem::path &path) {
    constexpr std::uint32_t text_url_rva = 0x1200;
    constexpr std::uint32_t proposed_rva = 0x1240;
    constexpr std::uint32_t unknown_url_rva = 0x1280;
    constexpr std::uint32_t output_rva = 0x12c0;
    constexpr std::uint32_t imports_rva = 0x1300;
    constexpr std::uint32_t dll_rva = 0x1340;
    constexpr std::uint32_t int_rva = 0x1360;
    constexpr std::uint32_t iat_rva = 0x1380;
    constexpr std::uint32_t name_rva = 0x13a0;
    constexpr std::uint32_t invalid_argument = 0x80070057;

    std::vector<std::uint8_t> section(0x500);
    std::vector<std::uint8_t> code;
    std::vector<std::size_t> failure_jumps;
    const auto emit = [&](std::initializer_list<std::uint8_t> values) {
        code.insert(code.end(), values.begin(), values.end());
    };
    const auto emit_rip_relative = [&](std::initializer_list<std::uint8_t> prefix,
                                       std::uint32_t target) {
        code.insert(code.end(), prefix.begin(), prefix.end());
        const auto next = section_rva + static_cast<std::uint32_t>(code.size()) + 4;
        append32(code, target - next);
    };
    const auto emit_failure_jump = [&](bool equal) {
        failure_jumps.push_back(code.size());
        emit({0x0f, static_cast<std::uint8_t>(equal ? 0x84 : 0x85), 0, 0, 0, 0});
    };
    const auto emit_stack_pointer = [&](std::uint8_t offset, std::uint32_t target) {
        emit_rip_relative({0x48, 0x8d, 0x05}, target); // lea rax,[target]
        emit({0x48, 0x89, 0x44, 0x24, offset});        // mov [rsp+offset],rax
    };
    const auto emit_stack_constant = [&](std::uint8_t offset, std::uint32_t value) {
        emit({0x48, 0xc7, 0x44, 0x24, offset});
        append32(code, value);
    };
    const auto emit_call = [&](std::uint32_t url, std::uint32_t proposed, bool output) {
        emit({0x31, 0xc9});                         // xor ecx,ecx (IBindCtx)
        emit_rip_relative({0x48, 0x8d, 0x15}, url); // lea rdx,[URL]
        emit({0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9}); // xor r8d,r8d; xor r9d,r9d
        if (proposed == 0) {
            emit_stack_constant(0x20, 0); // proposed MIME
        } else {
            emit_stack_pointer(0x20, proposed);
        }
        emit_stack_constant(0x28, 1); // FMFD_URLASFILENAME
        if (output) {
            emit_stack_pointer(0x30, output_rva); // MIME output
        } else {
            emit_stack_constant(0x30, 0);
        }
        emit_stack_constant(0x38, 0);             // reserved
        emit_rip_relative({0xff, 0x15}, iat_rva); // call FindMimeFromData
    };

    emit({0x48, 0x83, 0xec, 0x48}); // sub rsp,0x48
    emit_call(text_url_rva, proposed_rva, true);
    emit({0x85, 0xc0});                                // test eax,eax
    emit_failure_jump(false);                          // jne fail
    emit_rip_relative({0x48, 0x8b, 0x05}, output_rva); // mov rax,[output]
    emit({0x48, 0x85, 0xc0});                          // test rax,rax
    emit_failure_jump(true);                           // je fail
    emit({0x66, 0x83, 0x38, 0x74});                    // cmp word ptr [rax],'t'
    emit_failure_jump(false);                          // jne fail

    emit_rip_relative({0x48, 0xc7, 0x05}, output_rva); // mov qword [output],0
    append32(code, 0);
    emit_call(unknown_url_rva, 0, true);
    emit({0x85, 0xc0});                                // test eax,eax
    emit_failure_jump(true);                           // je fail: expected native failure
    emit_rip_relative({0x48, 0x8b, 0x05}, output_rva); // mov rax,[output]
    emit({0x48, 0x85, 0xc0});
    emit_failure_jump(false); // jne fail: output must remain null

    emit_call(text_url_rva, proposed_rva, false);
    emit({0x3d}); // cmp eax,E_INVALIDARG
    append32(code, invalid_argument);
    emit_failure_jump(false);                         // jne fail
    emit({0x31, 0xc0, 0x48, 0x83, 0xc4, 0x48, 0xc3}); // return 0
    const auto failure_offset = static_cast<std::uint32_t>(code.size());
    emit({0xb8, 0x01, 0, 0, 0, 0x48, 0x83, 0xc4, 0x48, 0xc3}); // return 1
    for (const auto jump : failure_jumps) {
        put32(code, jump + 2, failure_offset - static_cast<std::uint32_t>(jump + 6));
    }
    std::copy(code.begin(), code.end(), section.begin());

    const auto offset = [](std::uint32_t rva) { return rva - section_rva; };
    const auto put_wide = [&](std::uint32_t rva, const std::u16string &value) {
        for (std::size_t index = 0; index < value.size(); ++index) {
            put16(section, offset(rva) + index * 2, value[index]);
        }
        put16(section, offset(rva) + value.size() * 2, 0);
    };
    put_wide(text_url_rva, u"sample.txt");
    put_wide(proposed_rva, u"text/plain");
    put_wide(unknown_url_rva, u"sample.cpuemu_unknown_mime_type");
    put64(section, offset(output_rva), 0x12345678);
    put32(section, offset(imports_rva), int_rva);
    put32(section, offset(imports_rva) + 12, dll_rva);
    put32(section, offset(imports_rva) + 16, iat_rva);
    const std::string dll = "URLMON.dll";
    std::copy(dll.begin(), dll.end(), section.begin() + offset(dll_rva));
    const std::string import = "FindMimeFromData";
    put64(section, offset(int_rva), name_rva);
    put64(section, offset(iat_rva), name_rva);
    std::copy(import.begin(), import.end(), section.begin() + offset(name_rva) + 2);
    write_pe(path, section, imports_rva, 40, iat_rva, 16);
}

} // namespace cpuemu::fixtures
