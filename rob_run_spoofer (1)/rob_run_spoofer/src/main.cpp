// rob_run_spoofer - HWID spoofer for ROB RUN (Kefir, EAC-protected).
//
// Scope, stated plainly because it decides whether this tool is enough:
//   user-mode part  -> MachineGuid, HwProfileGuid, ProductId, volume serials,
//                      NIC MAC addresses. These are real changes with real
//                      effect, verified by read-back.
//   SMBIOS part     -> parsed and patched correctly, exported as a file. Serv-
//                      ing it back to the system needs the kernel filter in
//                      driver/, because user mode cannot answer
//                      NtQuerySystemInformation(FirmwareTableInformation).
//   disk firmware   -> not covered here; needs ATA identify hooks (driver).
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <chrono>
#include <fstream>
#include <string>
#include <vector>

#include "hwid/portable/idgen.hpp"
#include "hwid/portable/pe.hpp"
#include "hwid/portable/smbios_patch.hpp"
#include "hwid/win/acpurge.hpp"
#include "hwid/win/backup.hpp"
#include "hwid/win/cleanup.hpp"
#include "hwid/win/gamefiles.hpp"
#include "hwid/win/hosts.hpp"
#include "hwid/win/machine.hpp"
#include "hwid/win/netreset.hpp"
#include "hwid/win/driver.hpp"
#include "hwid/win/netadapter.hpp"
#include "hwid/win/reg.hpp"
#include "hwid/win/smbios.hpp"
#include "hwid/win/storage.hpp"
#include "hwid/win/syscmd.hpp"
#include "hwid/win/util.hpp"
#include "hwid/win/volume.hpp"

namespace {

using namespace hwid;

constexpr const wchar_t* kMachineGuidKey = L"SOFTWARE\\Microsoft\\Cryptography";
constexpr const wchar_t* kHwProfileKey =
    L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
constexpr const wchar_t* kCurrentVersionKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
constexpr const wchar_t* kSqmClientKey = L"SOFTWARE\\Microsoft\\SQMClient";

struct Options {
    bool dry_run = false;
    bool do_registry = true;
    bool do_volume = true;
    bool do_mac = true;
    bool do_smbios = true;
    bool restart_adapters = false;
    bool release_ip = false;
    bool reset_firewall = false;
    bool remove_appx = false;
    bool remove_hosts_block = false;
    bool deep_clean = false;
    bool clean_browsers = false;
    bool confirmed = false;
    std::wstring new_name;
    bool seed_set = false;
    uint64_t seed = 0;
    std::wstring journal_path;
};

struct Profile {
    std::array<uint8_t, 16> system_uuid{};
    std::array<uint8_t, 16> profile_uuid{};
    std::string machine_guid;
    std::string hw_profile_guid;
    std::string product_id;
    std::string sqm_machine_id;  // HKLM\SOFTWARE\Microsoft\SQMClient\MachineId
};

std::string product_id_from(Rng& rng) {
    // 00330-NNNNN-00000-AANNN, the shape a retail Windows install reports.
    char buf[40];
    std::snprintf(buf, sizeof buf, "00330-%05u-00000-AA%03u", rng.range(10000, 99999),
                  rng.range(100, 999));
    return buf;
}

Profile make_profile(uint64_t seed, size_t dimm_count) {
    Rng rng(seed);
    Profile p;
    p.system_uuid = make_uuid_v4(rng);
    p.profile_uuid = make_uuid_v4(rng);
    p.machine_guid = format_guid_lower(p.system_uuid);
    p.hw_profile_guid = "{" + format_guid_lower(p.profile_uuid) + "}";
    p.product_id = product_id_from(rng);
    // SQMClient\MachineId is a separate GUID that survives a MachineGuid change
    // and is still readable without any driver, so it is worth replacing too.
    p.sqm_machine_id = "{" + format_guid_lower(make_uuid_v4(rng)) + "}";

    (void)dimm_count;
    return p;
}

void out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stdout, fmt, ap);
    va_end(ap);
    std::printf("\n");
}

std::string hexdump(const std::vector<uint8_t>& data, size_t limit) {
    std::string text;
    char buf[8];
    for (size_t i = 0; i < data.size() && i < limit; ++i) {
        std::snprintf(buf, sizeof buf, "%02X ", data[i]);
        text += buf;
    }
    return text;
}

// SMBIOS Type 1 UUID at 0x08, rendered the way a UUID parser would print it.
std::string smbios_uuid_text(const std::vector<uint8_t>& raw) {
    const std::vector<uint8_t> bytes = smbios::read_bytes_field(raw, 1, 0x08, 16);
    if (bytes.size() != 16) return "(absent)";
    std::array<uint8_t, 16> u{};
    std::copy(bytes.begin(), bytes.end(), u.begin());
    return format_guid_lower(u);
}

// ---------------------------------------------------------------- dump ------

int cmd_dump() {
    const bool elevated = win::is_elevated();
    out("elevation: %s", elevated ? "yes" : "no (dump works, apply does not)");

    win::RegValue v;
    std::string err;

    if (win::reg_read(HKEY_LOCAL_MACHINE, kMachineGuidKey, L"MachineGuid", v, err)) {
        out("MachineGuid      : %s", win::to_utf8(win::reg_value_text(v)).c_str());
    } else {
        out("MachineGuid      : read failed: %s", err.c_str());
    }
    if (win::reg_read(HKEY_LOCAL_MACHINE, kHwProfileKey, L"HwProfileGuid", v, err)) {
        out("HwProfileGuid    : %s", win::to_utf8(win::reg_value_text(v)).c_str());
    } else {
        out("HwProfileGuid    : read failed: %s", err.c_str());
    }
    if (win::reg_read(HKEY_LOCAL_MACHINE, kCurrentVersionKey, L"ProductId", v, err)) {
        out("ProductId        : %s", win::to_utf8(win::reg_value_text(v)).c_str());
    } else {
        out("ProductId        : read failed: %s", err.c_str());
    }
    if (win::reg_read(HKEY_LOCAL_MACHINE, kSqmClientKey, L"MachineId", v, err)) {
        out("SQM MachineId    : %s", win::to_utf8(win::reg_value_text(v)).c_str());
    } else {
        out("SQM MachineId    : read failed: %s", err.c_str());
    }
    out("ComputerName     : %s", win::to_utf8(win::computer_name()).c_str());

    out("");
    out("volumes (boot sector field / what the filesystem API reports):");
    for (const auto& root : win::volume_list()) {
        win::VolumeSerialSlot slot;
        DWORD low = 0;
        std::string e;
        char boot[48] = "-";
        if (win::volume_boot_serial(root, slot, e)) {
            std::snprintf(boot, sizeof boot, "%016llX",
                          static_cast<unsigned long long>(slot.value));
            if (win::volume_serial(root, low, e)) {
                out("  %-4s %-5s 0x%02X/%u  boot %s  api %08lX", win::to_utf8(root).c_str(),
                    win::fs_name(slot.fs), slot.offset, slot.size, boot,
                    static_cast<unsigned long>(low));
            } else {
                out("  %-4s %-5s 0x%02X/%u  boot %s", win::to_utf8(root).c_str(),
                    win::fs_name(slot.fs), slot.offset, slot.size, boot);
            }
        } else {
            out("  %-4s boot sector unreadable: %s", win::to_utf8(root).c_str(), e.c_str());
        }
    }

    out("");
    out("disks (firmware serial - the field the anti-cheat reads, not a registry value):");
    bool any_serial = false;
    for (const auto& d : win::storage_disks()) {
        if (!d.opened) continue;
        const double gb = static_cast<double>(d.size_bytes) / (1024.0 * 1024.0 * 1024.0);
        out("  disk %u  %-6s %s %s  serial [%s]  %.1f GB", d.index, d.bus.c_str(),
            d.vendor.c_str(), d.model.c_str(), d.serial.c_str(), gb);
        if (!d.serial.empty()) any_serial = true;
    }
    if (!any_serial) out("  no serial reported - unusual, check the drive");
    out("  note  это серийник из прошивки диска; ни реестр, ни apply его не меняют");
    out("  note  закрывается только kernel-фильтром на стеке disk.sys");

    out("");
    out("network adapters:");
    std::vector<win::Adapter> adapters;
    std::string e;
    if (win::adapter_list(adapters, e)) {
        for (const auto& a : adapters) {
            out("  %-45s %s NetworkAddress=%s", win::to_utf8(a.description).c_str(),
                a.looks_virtual ? "[virtual, skipped]" : "[physical, spoofable]",
                a.current_mac.empty() ? "(unset)" : win::to_utf8(a.current_mac).c_str());
        }
    } else {
        out("  enumeration failed: %s", e.c_str());
    }

    out("");
    out("SMBIOS:");
    std::vector<uint8_t> full;
    if (!win::read_smbios_raw(full, e)) {
        out("  read failed: %s", e.c_str());
        return 1;
    }
    out("  buffer %zu bytes, first 16: %s", full.size(), hexdump(full, 16).c_str());

    smbios::RawHeader hdr;
    std::vector<uint8_t> table;
    if (!smbios::split_raw(full, hdr, table, e)) {
        out("  raw header rejected: %s", e.c_str());
        return 1;
    }
    out("  raw header: SMBIOS %u.%u, dmi revision %u, table length %u, used20 %u",
        static_cast<unsigned>(hdr.major), static_cast<unsigned>(hdr.minor),
        static_cast<unsigned>(hdr.dmi_revision), hdr.length,
        static_cast<unsigned>(hdr.used20_calling_method));
    out("  table %zu bytes, %d structures", table.size(),
        static_cast<int>(smbios::describe(table).size()));
    out("  System    serial [%s]  uuid %s",
        smbios::read_string_field(table, 1, 0x07).c_str(),
        smbios_uuid_text(table).c_str());
    out("  Baseboard serial [%s]", smbios::read_string_field(table, 2, 0x07).c_str());
    out("  Chassis   serial [%s]  asset [%s]",
        smbios::read_string_field(table, 3, 0x07).c_str(),
        smbios::read_string_field(table, 3, 0x08).c_str());
    // 0x20 is Serial Number per the spec; 0x23 is Core Count, not a string field.
    out("  Processor serial [%s]", smbios::read_string_field(table, 4, 0x20).c_str());
    out("  Processor asset  [%s]", smbios::read_string_field(table, 4, 0x21).c_str());
    out("  Memory    serial [%s]", smbios::read_string_field(table, 17, 0x18).c_str());

    out("");
    out("raw structure map:");
    for (const auto& line : smbios::describe(table)) out("  %s", line.c_str());
    return 0;
}

// ---------------------------------------------------------------- apply -----

struct ChangeResult {
    int applied = 0;
    int failed = 0;
    int skipped = 0;
};

void report(ChangeResult& r, bool ok, const std::string& what, const std::string& err) {
    if (ok) {
        ++r.applied;
        out("  ok    %s", what.c_str());
    } else {
        ++r.failed;
        out("  FAIL  %s -- %s", what.c_str(), err.c_str());
    }
}

int cmd_apply(const Options& opt) {
    const bool elevated = win::is_elevated();
    if (!elevated && !opt.dry_run) {
        out("нужен elevated процесс: apply пишет в HKLM, в boot sector и в driver keys.");
        return 2;
    }

    const uint64_t seed = opt.seed_set ? opt.seed
                                       : (::GetTickCount64() * 0x9E3779B97F4A7C15ull) ^
                                             (static_cast<uint64_t>(::GetTickCount64()) << 17);
    // The number of Memory Device structures decides how many distinct DIMM
    // serials the profile needs, so the SMBIOS table is read up front. Patching
    // still happens later, in the SMBIOS section, from this same buffer.
    std::vector<uint8_t> smbios_raw;
    smbios::RawHeader smbios_hdr;
    std::vector<uint8_t> smbios_table;
    std::string smbios_err;
    bool smbios_ready = false;
    size_t dimm_count = 0;
    if (opt.do_smbios) {
        if (win::read_smbios_raw(smbios_raw, smbios_err) &&
            smbios::split_raw(smbios_raw, smbios_hdr, smbios_table, smbios_err)) {
            smbios_ready = true;
            dimm_count = smbios::count_structures(smbios_table, 17);
        }
    }

    // SMBIOS values are derived from the table, not from the profile: every
    // replacement has to occupy exactly as many bytes as the value it replaces,
    // otherwise the table length changes and an in-place patch becomes impossible.
    smbios::PatchRequest smbios_req;
    std::vector<std::string> smbios_notes;
    if (smbios_ready) {
        Rng smbios_rng(seed ^ 0xC0FFEE1234ABCDEFull);
        if (!smbios::make_same_length_request(smbios_table, smbios_rng, smbios_req,
                                             smbios_notes)) {
            smbios_ready = false;
            smbios_err = "no SMBIOS field could be patched with a same-length value";
        }
    }

    const Profile p = make_profile(seed, dimm_count);
    out("seed: %llu  (это же значение в --seed даёт тот же набор)", 
        static_cast<unsigned long long>(seed));

    win::Journal journal;
    std::string err;
    if (!opt.dry_run) {
        wchar_t exe[MAX_PATH] = {};
        ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const std::filesystem::path exe_dir = std::filesystem::path(exe).parent_path();
        if (!journal.open(exe_dir.wstring(), err)) {
            out("journal: %s", err.c_str());
            return 3;
        }
        out("journal: %s", win::to_utf8(journal.dir()).c_str());
        win::enable_privilege(SE_BACKUP_NAME);
        win::enable_privilege(SE_RESTORE_NAME);
    }

    ChangeResult res;

    if (opt.do_registry) {
        out("");
        out("registry:");
        struct Target {
            const wchar_t* subkey;
            const wchar_t* name;
            std::string value;
        };
        const Target targets[] = {
            {kMachineGuidKey, L"MachineGuid", p.machine_guid},
            {kHwProfileKey, L"HwProfileGuid", p.hw_profile_guid},
            {kCurrentVersionKey, L"ProductId", p.product_id},
            {kSqmClientKey, L"MachineId", p.sqm_machine_id},
        };
        for (const auto& t : targets) {
            const std::string label = win::to_utf8(std::wstring(t.name));
            if (opt.dry_run) {
                out("  plan  %s -> \"%s\"", label.c_str(), t.value.c_str());
                continue;
            }
            win::RegValue original;
            std::string e;
            if (!win::reg_read(HKEY_LOCAL_MACHINE, t.subkey, t.name, original, e)) {
                report(res, false, label, e);
                continue;
            }
            journal.reg_change(HKEY_LOCAL_MACHINE, original);
            if (!win::reg_write_string(HKEY_LOCAL_MACHINE, t.subkey, t.name,
                                       win::to_wide(t.value), e)) {
                report(res, false, label, e);
                continue;
            }
            win::RegValue check;
            if (!win::reg_read(HKEY_LOCAL_MACHINE, t.subkey, t.name, check, e)) {
                report(res, false, label, "written but unreadable: " + e);
                continue;
            }
            const std::string got = win::to_utf8(win::reg_value_text(check));
            if (got != t.value) {
                report(res, false, label, "read-back mismatch, got \"" + got + "\"");
                continue;
            }
            report(res, true, label + " -> \"" + got + "\"", {});
        }
    }

    if (opt.do_volume) {
        out("");
        out("volume serials:");
        Rng rng(seed ^ 0xA5A5A5A5A5A5A5A5ull);
        for (const auto& root : win::volume_list()) {
            win::VolumeSerialSlot slot;
            std::string e;
            if (!win::volume_boot_serial(root, slot, e)) {
                report(res, false, win::to_utf8(root), e);
                continue;
            }
            const uint64_t original = slot.value;
            // Keep the high half for NTFS and replace the low 32 bits: the low
            // DWORD is what GetVolumeInformation and wmic-style checks report.
            const uint64_t target =
                (slot.size == 8) ? ((original & 0xFFFFFFFF00000000ull) | make_volume_serial(rng))
                                 : make_volume_serial(rng);
            char from[48], to[48];
            std::snprintf(from, sizeof from, "%016llX", static_cast<unsigned long long>(original));
            std::snprintf(to, sizeof to, "%016llX", static_cast<unsigned long long>(target));
            if (!slot.writable) {
                ++res.skipped;
                out("  skip  %-4s %s at 0x%02X -- not writable by this build", 
                    win::to_utf8(root).c_str(), win::fs_name(slot.fs), slot.offset);
                continue;
            }
            if (opt.dry_run) {
                out("  plan  %-4s %s 0x%02X/%u  %s -> %s", win::to_utf8(root).c_str(),
                    win::fs_name(slot.fs), slot.offset, slot.size, from, to);
                continue;
            }
            journal.volume_change(root, original);
            if (!win::volume_set_boot_serial(root, target, e)) {
                report(res, false, win::to_utf8(root), e);
                continue;
            }
            // The boot sector is verified inside volume_set_boot_serial. What the
            // filesystem API reports is a separate question: NTFS caches the ID at
            // mount time, so this usually still shows the old value until reboot.
            DWORD api_now = 0;
            std::string api_note = "";
            if (win::volume_serial(root, api_now, e)) {
                char api_buf[16];
                std::snprintf(api_buf, sizeof api_buf, "%08lX",
                              static_cast<unsigned long>(api_now));
                api_note = api_now == static_cast<DWORD>(target & 0xFFFFFFFFull)
                               ? " (filesystem already reports it)"
                               : std::string(" (filesystem still reports ") + api_buf +
                                     ", takes effect on remount/reboot)";
            }
            report(res, true, win::to_utf8(root) + " -> " + to + api_note, {});
        }
    }

    if (opt.do_mac) {
        out("");
        out("MAC addresses:");
        std::vector<win::Adapter> adapters;
        std::string e;
        if (!win::adapter_list(adapters, e)) {
            report(res, false, "adapter enumeration", e);
        } else {
            Rng rng(seed ^ 0x5A5A5A5A5A5A5A5Aull);
            const std::array<uint8_t, 3> oui = {0x00, 0x1A, 0x2B};
            for (const auto& a : adapters) {
                const std::string label = win::to_utf8(a.description) + " (" +
                                          win::to_utf8(a.instance_id) + ")";
                if (a.looks_virtual) {
                    ++res.skipped;
                    out("  skip  %s -- virtual adapter", label.c_str());
                    continue;
                }
                const std::string mac = make_mac(rng, oui);
                if (opt.dry_run) {
                    out("  plan  %s -> %s", label.c_str(), mac.c_str());
                    continue;
                }
                journal.mac_change(a.class_subkey, a.current_mac);
                if (!win::adapter_set_network_address(a, win::to_wide(mac), e)) {
                    report(res, false, label, e);
                    continue;
                }
                if (opt.restart_adapters) {
                    if (!win::adapter_restart(a, e)) {
                        report(res, false, label, "NetworkAddress set, restart failed: " + e);
                        continue;
                    }
                }
                report(res, true, label + " -> " + mac +
                                      (opt.restart_adapters ? " (adapter cycled)"
                                                            : " (needs adapter restart or reboot)"),
                       {});
            }
        }
    }

    if (opt.do_smbios) {
        out("");
        out("SMBIOS:");
        if (!smbios_ready) {
            report(res, false, "read", smbios_err);
        } else {
            const std::vector<uint8_t>& raw = smbios_raw;
            const smbios::RawHeader& hdr = smbios_hdr;
            const std::vector<uint8_t>& table = smbios_table;
            out("  info  SMBIOS %u.%u, table %zu bytes, %zu memory device(s)",
                static_cast<unsigned>(hdr.major), static_cast<unsigned>(hdr.minor), table.size(),
                dimm_count);
            for (const auto& note : smbios_notes) out("  note  %s", note.c_str());
            const auto rep = smbios::apply(table, smbios_req, smbios::Strict::No);
            if (rep.parsed_clean && rep.table.size() != table.size()) {
                report(res, false, "SMBIOS",
                       "table length changed from " + std::to_string(table.size()) + " to " +
                           std::to_string(rep.table.size()) +
                           " -- in-place patch would be impossible, nothing written");
            } else if (!rep.parsed_clean) {
                report(res, false, "parse", rep.skipped.empty() ? "unknown" : rep.skipped[0]);
            } else {
                for (const auto& line : rep.applied) out("  ok    %s", line.c_str());
                for (const auto& line : rep.skipped) out("  skip  %s", line.c_str());
                res.applied += static_cast<int>(rep.applied.size());
                res.skipped += static_cast<int>(rep.skipped.size());

                if (opt.dry_run) {
                    out("  plan  patched table kept in memory only");
                } else {
                    const std::filesystem::path dir(journal.dir());
                    const std::filesystem::path orig = dir / "smbios_original.bin";
                    const std::filesystem::path patched = dir / "smbios_patched.bin";
                    // Written as RawSMBIOSData (header + structures) because
                    // that is the exact byte layout a driver has to hand back.
                    const std::vector<uint8_t> patched_raw = smbios::join_raw(hdr, rep.table);
                    std::ofstream(orig, std::ios::binary)
                        .write(reinterpret_cast<const char*>(raw.data()),
                               static_cast<std::streamsize>(raw.size()));
                    std::ofstream(patched, std::ios::binary)
                        .write(reinterpret_cast<const char*>(patched_raw.data()),
                               static_cast<std::streamsize>(patched_raw.size()));
                    journal.smbios_export(patched.wstring());
                    out("  file  %s", win::to_utf8(patched.wstring()).c_str());
                    out("  note  таблица не применяется без kernel-драйвера из driver/");
                }
            }
        }
    }

    if (!opt.dry_run) {
        journal.note("seed " + std::to_string(seed));
        if (!journal.flush(err)) {
            out("");
            out("journal flush: %s", err.c_str());
            return 3;
        }
    }

    out("");
    out("итого: applied %d, failed %d, skipped %d", res.applied, res.failed, res.skipped);
    if (res.failed > 0) {
        out("часть шагов не легла — смотри строки FAIL выше, journal уже содержит оригиналы");
        return 4;
    }
    out("MAC и часть SMBIOS вступят в силу после перезагрузки, если адаптер не перезапущен");
    return 0;
}

// -------------------------------------------------------------- restore -----

int cmd_restore(const Options& opt) {
    std::wstring path = opt.journal_path;
    if (path.empty()) {
        wchar_t exe[MAX_PATH] = {};
        ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const std::filesystem::path dir =
            std::filesystem::path(exe).parent_path() / "backup";
        std::error_code ec;
        if (!std::filesystem::exists(dir, ec)) {
            out("backup/ рядом с exe не найден, укажи --journal <path>");
            return 1;
        }
        std::filesystem::file_time_type best{};
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            if (!entry.is_directory()) continue;
            const auto candidate = entry.path() / "journal.txt";
            if (!std::filesystem::exists(candidate)) continue;
            const auto t = std::filesystem::last_write_time(candidate);
            if (best == std::filesystem::file_time_type{} || t > best) {
                best = t;
                path = candidate.wstring();
            }
        }
        if (path.empty()) {
            out("journal.txt не найден ни в одном backup/*, укажи --journal <path>");
            return 1;
        }
    }

    out("restore from: %s", win::to_utf8(path).c_str());
    std::vector<std::string> results;
    std::string err;
    if (!win::restore_from(path, results, err)) {
        out("%s", err.c_str());
        return 1;
    }
    for (const auto& line : results) out("  %s", line.c_str());
    out("");
    out("MAC вернётся после перезапуска адаптера или ребута");
    return 0;
}

// ------------------------------------------------------------------ cli -----


// --------------------------------------------------------------- driver -----
// The only way SMBIOS leaves its file: hand both tables to driver/hwid_filter
// and let it answer NtQuerySystemInformation from the patched copy. Everything
// here degrades to a readable message when the driver is not loaded, because
// that is the normal state on a fresh machine.

namespace fs = std::filesystem;

static fs::path newest_journal_dir() {
    wchar_t exe[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const fs::path root = fs::path(exe).parent_path() / "backup";
    std::error_code ec;
    fs::path best;
    fs::file_time_type best_t{};
    if (!fs::exists(root, ec)) return best;
    for (const auto& entry : fs::directory_iterator(root, ec)) {
        if (!entry.is_directory()) continue;
        const fs::path j = entry.path() / "journal.txt";
        if (!fs::exists(j)) continue;
        const auto t = fs::last_write_time(j);
        if (best.empty() || t > best_t) {
            best_t = t;
            best = entry.path();
        }
    }
    return best;
}

static bool read_whole(const fs::path& path, std::vector<uint8_t>& out, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        err = "не читается " + win::to_utf8(path.wstring());
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    if (out.empty()) {
        err = "пустой файл " + win::to_utf8(path.wstring());
        return false;
    }
    return true;
}

int cmd_driver(const Options& opt, const std::wstring& action) {
    win::DriverClient client;
    std::string err;

    if (action == L"status") {
        if (!client.open(err)) {
            out("драйвер: %s", err.c_str());
            out("  это ожидаемо, пока не загружен driver/hwid_filter.sys");
            return 1;
        }
        win::DriverStatus st;
        if (!client.status(st, err)) {
            out("status: %s", err.c_str());
            return 1;
        }
        out("драйвер на связи");
        out("  build            %u", st.build);
        out("  таблица залита   %s", st.table_loaded ? "да" : "нет");
        out("  хук стоит        %s", st.hook_installed ? "да" : "нет");
        out("  сигнатура нашлась %s", st.signature_match ? "да" : "нет");
        const bool hooked_entry = st.prologue_first == 0x000025FFu;
        const bool plain_entry = st.prologue_first == 0x83485340u;  // 40 53 48 83
        out("  prologue[0..3]   %08X  %s", st.prologue_first,
            hooked_entry   ? "(FF 25 - наш прыжок)"
            : plain_entry ? "(40 53 48 83 - оригинал на месте)"
                          : "(ни то, ни другое - смотри pattern)");
        if (!st.signature_match) {
            out("  без строки в g_Signatures[] хук не ставится - см. driver\\README.md");
        }
        return 0;
    }

    if (action == L"prologue") {
        if (!client.open(err)) {
            out("драйвер: %s", err.c_str());
            return 1;
        }
        std::vector<uint8_t> bytes;
        if (!client.read_prologue(bytes, err)) {
            out("prologue: %s", err.c_str());
            return 1;
        }
        out("первые %zu байт NtQuerySystemInformation:", bytes.size());
        std::string line;
        char buf[8];
        for (size_t i = 0; i < bytes.size(); ++i) {
            std::snprintf(buf, sizeof buf, "%02X ", bytes[i]);
            line += buf;
            if ((i + 1) % 16 == 0) {
                out("  %s", line.c_str());
                line.clear();
            }
        }
        if (!line.empty()) out("  %s", line.c_str());
        out("");
        win::DriverStatus st;
        if (client.status(st, err)) {
            out("build %u", st.build);
        }
        out("эти 16 байт идут в g_Signatures[] как Pattern вместе с build;");
        out("PrologueLength считается по границе инструкции:");
        out("  objdump -D -b binary -mi386:x86-64 --adjust-vma=0 prologue.bin");
        return 0;
    }

    if (action == L"push") {
        fs::path dir = opt.journal_path.empty() ? newest_journal_dir()
                                                : fs::path(opt.journal_path).parent_path();
        if (dir.empty()) {
            out("не нашёл backup\\<stamp>\\ рядом с exe, укажи --journal <path>");
            return 1;
        }
        std::vector<uint8_t> orig;
        std::vector<uint8_t> patch;
        if (!read_whole(dir / "smbios_original.bin", orig, err) ||
            !read_whole(dir / "smbios_patched.bin", patch, err)) {
            out("%s", err.c_str());
            out("  оба файла пишет apply; если их нет - прогони RUNME.bat");
            return 1;
        }
        if (orig.size() != patch.size()) {
            out("размеры не совпали: original %zu, patched %zu", orig.size(), patch.size());
            out("  драйвер такое отвергнет: in-place замена требует равной длины");
            return 1;
        }
        out("таблицы: %zu байт каждая (равны)", orig.size());

        // The driver validates the pair before trusting it. Running the same
        // checks here means a rejection never happens on the far side of an
        // IOCTL, where the message is harder to read.
        smbios::RawHeader phdr;
        std::vector<uint8_t> ptable;
        if (!smbios::split_raw(patch, phdr, ptable, err)) {
            out("patched не разбирается: %s", err.c_str());
            return 1;
        }
        if (phdr.major != 2 && phdr.major != 3) {
            out("в patched major = %u, драйвер ждёт 2 или 3", phdr.major);
            return 1;
        }
        if (ptable.empty() || (ptable[0] != 0x00 && ptable[0] != 0x01)) {
            out("первая структура не BIOS(0) и не System(1) - драйвер такое отвергнет");
            return 1;
        }
        out("  SMBIOS %u.%u, таблица %zu байт, первая структура type %u", phdr.major,
            phdr.minor, ptable.size(), ptable[0]);
        if (!client.open(err)) {
            out("драйвер: %s", err.c_str());
            out("  сначала загрузи driver/hwid_filter.sys (см. driver\\README.md)");
            return 1;
        }
        if (!client.set_table(orig, patch, err)) {
            out("set_table: %s", err.c_str());
            return 1;
        }
        out("  таблица принята");
        if (!client.patch(err)) {
            out("patch: %s", err.c_str());
            out("  чаще всего это значит: в g_Signatures[] нет строки под этот билд");
            return 1;
        }
        out("  хук поставлен");

        // Self-check: after the install the entry has to start with our absolute
        // jump, FF 25 00 00 00 00 00 00, so the first four bytes read 0x000025FF.
        // Anything else means the trampoline went in somewhere unexpected.
        win::DriverStatus st;
        if (client.status(st, err)) {
            out("");
            if (st.prologue_first == 0x000025FFu) {
                out("  проверка: во входе FF 25 (наш прыжок) - сходится");
            } else {
                out("  проверка: во входе %08X, ожидалось 000025FF - хук не там, где ждём",
                    st.prologue_first);
            }
        }
        out("");
        out("проверь: powershell -c \"$b=Get-CimInstance Win32_BaseBoard; $b.SerialNumber\"");
        out("должен вернуть новое значение, а не DGH47R44CY");
        out("и UUID: powershell -c \"$p=Get-CimInstance Win32_ComputerSystemProduct; $p.UUID\"");
        out("должен быть не dc561374-c43c-11c5-06e8-0278cf5ee904");
        return 0;
    }

    if (action == L"clear") {
        if (!client.open(err)) {
            out("драйвер: %s", err.c_str());
            return 1;
        }
        if (!client.clear(err)) {
            out("clear: %s", err.c_str());
            return 1;
        }
        out("таблица сброшена, оригинальный SMBIOS отвечает снова");
        out("  сам хук остаётся в памяти до перезагрузки - это осознанно");
        return 0;
    }

    out("driver: неизвестное действие, есть status | push | clear | prologue");
    return 1;
}


// ------------------------------------------------------- prologue from file --
// Reads the entry of an exported kernel function out of the PE on disk. This is
// the way to get the bytes without the driver loaded, which matters because the
// driver is exactly what needs them.

static uint32_t os_build() {
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (ntdll != nullptr) {
        using Fn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
        // GetProcAddress returns FARPROC; going through void* keeps -Wcast-function-type
        // quiet, which the build treats as an error.
        const void* raw = reinterpret_cast<const void*>(::GetProcAddress(ntdll, "RtlGetVersion"));
        const auto fn = reinterpret_cast<Fn>(raw);
        if (fn != nullptr) {
            RTL_OSVERSIONINFOW vi{};
            vi.dwOSVersionInfoSize = sizeof vi;
            if (fn(&vi) == 0) return vi.dwBuildNumber;
        }
    }
    return 0;
}

int cmd_prologue_file(const std::wstring& path_in) {
    const std::wstring path =
        path_in.empty() ? std::wstring(L"C:\\Windows\\System32\\ntoskrnl.exe") : path_in;

    // mingw's ifstream has no wstring overload; std::filesystem::path goes through.
    std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (!f) {
        out("не читается %s", win::to_utf8(path).c_str());
        out("  путь по умолчанию C:\\Windows\\System32\\ntoskrnl.exe, можно передать свой");
        return 1;
    }
    std::vector<uint8_t> image((std::istreambuf_iterator<char>(f)),
                               std::istreambuf_iterator<char>());
    out("файл: %s, %zu байт", win::to_utf8(path).c_str(), image.size());

    pe::ExportInfo info;
    std::string err;
    if (!pe::find_export(image, "NtQuerySystemInformation", info, err)) {
        out("PE: %s", err.c_str());
        return 1;
    }
    out("машина: %s, TimeDateStamp 0x%08X", pe::machine_name(info.machine), info.timestamp);
    out("NtQuerySystemInformation: RVA 0x%08X, файловое смещение 0x%08X", info.rva,
        info.file_offset);

    std::vector<uint8_t> bytes;
    if (!pe::export_bytes(image, "NtQuerySystemInformation", 64, bytes, err)) {
        out("байты: %s", err.c_str());
        return 1;
    }

    out("");
    out("первые %zu байт:", bytes.size());
    std::string line;
    char buf[8];
    for (size_t i = 0; i < bytes.size(); ++i) {
        std::snprintf(buf, sizeof buf, "%02X ", bytes[i]);
        line += buf;
        if ((i + 1) % 16 == 0) {
            out("  %s", line.c_str());
            line.clear();
        }
    }
    if (!line.empty()) out("  %s", line.c_str());

    out("");
    out("build текущей системы: %u", os_build());
    out("строка для driver/hwid_filter.c (PrologueLength и порядок байт проверить):");
    std::string pat;
    for (size_t i = 0; i < 16 && i < bytes.size(); ++i) {
        std::snprintf(buf, sizeof buf, "%s0x%02X", i ? ", " : "", bytes[i]);
        pat += buf;
    }
    out("    { %u, { %s }, 0 },", os_build(), pat.c_str());
    out("");
    out("PrologueLength вместо 0: граница целой инструкции после 14-го байта");
    out("  14 байт - это FF 25 00000000 + адрес, которым перекрывается вход");
    out("  objdump -D -b binary -mi386:x86-64 -M intel --adjust-vma=0 ntoskrnl_entry.bin");
    out("");
    out("ВАЖНО: файл хранит образ до релокаций. Если ядро переписало вход при");
    out("загрузке, байты в памяти не совпадут с этими - драйвер тогда честно");
    out("скажет signature_match = 0 и не поставит хук. Проверка - status");
    out("после push: prologue_first должен совпасть с первыми 4 байтами выше.");
    return 0;
}


// ------------------------------------------------------------- cleanup ------
// The part of a "full spoofer" that changes no identifiers. Everything here
// removes traces written while the old identifiers where in use.

static void print_cleanup(const win::CleanupReport& rep) {
    for (const auto& item : rep.items) {
        if (item.files == 0 && item.note == "not present") continue;
        const std::string skipped =
            item.skipped == 0 ? std::string()
                              : " (" + std::to_string(item.skipped) + " занято)";
        out("  %-8s %6zu files  %8.1f MB  %s%s%s", item.ok ? "ok" : "warn", item.files,
            static_cast<double>(item.bytes) / (1024.0 * 1024.0), item.what.c_str(),
            skipped.c_str(), item.note.empty() ? "" : ("  [" + item.note + "]").c_str());
    }
    out("");
    out("итого: %zu файлов, %.1f MB", rep.total_files(),
        static_cast<double>(rep.total_bytes()) / (1024.0 * 1024.0));
}

int cmd_clean(const Options& opt) {
    if (!win::is_elevated()) {
        out("нужен админ: часть путей под %PROGRAMDATA% и журналы событий иначе не чистятся");
        return 2;
    }
    (void)opt;
    std::string err;

    win::CleanupReport temp;
    if (!win::clean_temp(temp, err)) {
        out("temp: %s", err.c_str());
        return 1;
    }
    out("временные файлы и дампы:");
    print_cleanup(temp);

    win::CleanupReport logs;
    if (!win::clean_event_logs(logs, err)) {
        out("event logs: %s", err.c_str());
    } else {
        out("");
        out("журналы событий:");
        print_cleanup(logs);
    }

    // Cookies and history are NOT touched unless asked. Deleting them logs the
    // user out of every site and has nothing to do with HWID.
    if (opt.clean_browsers) {
        win::CleanupReport browsers;
        if (!win::clean_browsers(browsers, err)) {
            out("browsers: %s", err.c_str());
        } else {
            out("");
            out("cookies и история браузеров (--browsers):");
            print_cleanup(browsers);
            out("  закрытый браузер чистится целиком, открытый оставляет залоченные файлы");
        }
    } else {
        out("");
        out("  браузер не трогаю: cookies и история остаются (включить: clean --browsers)");
    }

    win::CleanupReport traces;
    if (!win::clean_traces(traces, err)) {
        out("traces: %s", err.c_str());
    } else {
        out("");
        out("логи игр и античитов:");
        print_cleanup(traces);
    }

    if (opt.deep_clean) {
        win::CleanupReport deep;
        if (!win::clean_deep(deep, err)) {
            out("deep: %s", err.c_str());
        } else {
            out("");
            out("глубокая история (Amcache, SRUM, USB-накопители):");
            print_cleanup(deep);
            out("  USB-накопители получат статус нового устройства при следующем подключении");
        }
    }

    out("");
    out("чистка не меняет ни одного идентификатора - это уборка, а не спуф");
    return 0;
}

// -------------------------------------------------------------- network -----

int cmd_netreset(const Options& opt) {
    if (!win::is_elevated()) {
        out("нужен админ: winsock и tcp/ip reset без него откажут");
        return 2;
    }
    std::vector<win::NetStep> steps;
    std::string err;
    if (!win::net_reset(steps, opt.release_ip, opt.reset_firewall, err)) {
        out("%s", err.c_str());
        return 1;
    }
    int failed = 0;
    for (const auto& s : steps) {
        out("  %-4s %s%s", s.ok ? "ok" : "err", s.cmd.c_str(),
            s.ok ? "" : ("  (exit " + std::to_string(s.exit_code) + ")").c_str());
        if (!s.ok) ++failed;
    }
    out("");
    out("winsock и tcp/ip вступают в силу после ребута");
    out("MAC не меняется этой командой - для MAC нужен apply");
    if (failed != 0) out("шагов с ошибкой: %d (обычно это уже сброшенное состояние)", failed);
    return 0;
}

// ----------------------------------------------------------- anticheats ----

static void print_actions(const std::vector<win::ActionItem>& items) {
    for (const auto& i : items) {
        const char* tag = !i.found ? "нет" : (i.acted ? "ok" : "stop");
        out("  %-4s %s%s", tag, i.what.c_str(),
            i.note.empty() ? "" : ("  [" + i.note + "]").c_str());
    }
}

int cmd_stop_ac(void) {
    if (!win::is_elevated()) {
        out("нужен админ: sc stop и taskkill по античитам без него не пройдут");
        return 2;
    }
    std::vector<win::ActionItem> items;
    std::string err;
    if (!win::stop_anticheats(items, err)) {
        out("%s", err.c_str());
        return 1;
    }
    out("античиты и игры:");
    print_actions(items);
    out("");
    out("что осталось висеть - снимется только ребутом (kernel-драйверы AC так и работают)");
    return 0;
}

int cmd_purge_eac(void) {
    if (!win::is_elevated()) {
        out("нужен админ");
        return 2;
    }
    std::vector<win::ActionItem> items;
    std::string err;
    if (!win::purge_eac(items, err)) {
        out("%s", err.c_str());
        return 1;
    }
    out("EasyAntiCheat: ветки реестра и папки");
    print_actions(items);
    out("");
    out("игра переустановит EAC при следующем запуске - это нормальная цена этого шага");
    return 0;
}

int cmd_hosts(const Options& opt) {
    if (!win::is_elevated()) {
        out("нужен админ: hosts лежит в System32");
        return 2;
    }
    std::string err;
    if (opt.remove_hosts_block) {
        bool found = false;
        if (!win::hosts_remove_block(found, err)) {
            out("%s", err.c_str());
            return 1;
        }
        out(found ? "блок Xbox убран из hosts" : "блока Xbox в hosts не было");
        return 0;
    }
    std::vector<std::string> added;
    if (!win::hosts_apply_xbox_block(added, err)) {
        out("%s", err.c_str());
        return 1;
    }
    out("в hosts добавлено %zu строк, копия оригинала - hosts.bak:", added.size());
    for (const auto& line : added) out("  %s", line.c_str());
    out("");
    out("hosts не умеет wildcard: заблокированы только эти имена, поддомены - нет");
    return 0;
}

int cmd_unlink_xbox(const Options& opt) {
    if (!win::is_elevated()) {
        out("нужен админ");
        return 2;
    }
    std::vector<win::ActionItem> items;
    std::string err;
    if (!win::unlink_xbox(items, opt.remove_appx, err)) {
        out("%s", err.c_str());
        return 1;
    }
    out("Xbox:");
    print_actions(items);
    out("");
    out("службы отключены, вернуть: sc config <имя> start= demand");
    return 0;
}

int cmd_rename(const Options& opt) {
    if (!win::is_elevated()) {
        out("нужен админ: смена имени ПК требует прав");
        return 2;
    }
    const std::wstring current = win::computer_name();
    out("сейчас: %s", win::to_utf8(current).c_str());

    std::string name;
    if (!opt.new_name.empty()) {
        name = win::to_utf8(opt.new_name);
    } else {
        const uint64_t seed = opt.seed_set ? opt.seed : (::GetTickCount64() ^ 0x5EED5EED5EEDull);
        name = win::generate_computer_name(seed);
    }
    if (opt.dry_run) {
        out("план: %s (--dry-run, не записано)", name.c_str());
        return 0;
    }
    std::string err;
    const std::wstring before = current;
    if (!win::rename_computer(name, err)) {
        out("%s", err.c_str());
        return 1;
    }
    // Put the old name into the newest journal so RESTORE.bat brings it back
    // together with everything else from the same pass.
    const fs::path journal_dir = newest_journal_dir();
    if (!journal_dir.empty()) {
        std::string jerr;
        if (win::journal_append_hostname(journal_dir.wstring(), before, jerr)) {
            out("старое имя записано в журнал: %s",
                journal_dir.filename().string().c_str());
        } else {
            out("в журнал не записалось (%s) - вернуть имя можно так: spoofer rename --name %s",
                jerr.c_str(), win::to_utf8(before).c_str());
        }
    } else {
        out("журнала нет, старое имя: %s", win::to_utf8(before).c_str());
    }
    out("новое имя: %s", name.c_str());
    out("вступит в силу после ребута - имя живёт в объекте ядра, на лету не меняется");
    return 0;
}


// ------------------------------------------------- service / test signing ---
// These lived in .bat files before. Moving them into the binary is what lets the
// GUI be a single window instead of a folder of buttons.

static std::wstring self_exe() {
    wchar_t exe[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
    return exe;
}

static fs::path self_dir() {
    wchar_t exe[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
    return fs::path(exe).parent_path();
}

int cmd_svc_install(void) {
    if (!win::is_elevated()) {
        out("нужен админ");
        return 2;
    }
    const fs::path sys = self_dir() / "hwid_filter.sys";
    std::error_code ec;
    if (!fs::exists(sys, ec)) {
        out("не найден %s", win::to_utf8(sys.wstring()).c_str());
        out("  положи hwid_filter.sys рядом с exe");
        return 1;
    }
    out("драйвер: %s", win::to_utf8(sys.wstring()).c_str());

    auto run_show = [&](const std::wstring& cmd) {
        win::CmdResult res;
        std::string err;
        if (!win::run_capture(cmd, res, err)) {
            out("  %s -> %s", win::to_utf8(cmd).c_str(), err.c_str());
            return false;
        }
        out("  %s -> %lu", win::to_utf8(cmd).c_str(), res.exit_code);
        if (!res.output.empty()) out("%s", res.output.c_str());
        return res.exit_code == 0;
    };

    run_show(L"sc stop RobRunHwid");
    run_show(L"sc delete RobRunHwid");
    if (!run_show(L"sc create RobRunHwid type= kernel binPath= \"" + sys.wstring() + L"\"")) {
        out("");
        out("sc create отказал. Самое частое: нет тестового режима.");
        out("  bcdedit /set testsigning on, Secure Boot off, ребут");
        return 1;
    }
    if (!run_show(L"sc start RobRunHwid")) {
        out("");
        out("sc start отказал. Код 577 = подпись, 1275 = драйвер заблокирован,");
        out("  225 = уже загружается. Точный код выше.");
        return 1;
    }
    out("");
    out("загружен. дальше: SMBIOS -> драйвер (driver push)");
    return 0;
}

int cmd_svc_remove(void) {
    if (!win::is_elevated()) {
        out("нужен админ");
        return 2;
    }
    win::CmdResult res;
    std::string err;
    win::run_capture(L"sc stop RobRunHwid", res, err);
    out("sc stop -> %lu", res.exit_code);
    win::run_capture(L"sc delete RobRunHwid", res, err);
    out("sc delete -> %lu", res.exit_code);
    return 0;
}

int cmd_testsigning(const std::wstring& arg) {
    if (!win::is_elevated()) {
        out("нужен админ");
        return 2;
    }
    const bool on = arg != L"off";
    win::CmdResult res;
    std::string err;
    win::run_capture(std::wstring(L"bcdedit /set testsigning ") + (on ? L"on" : L"off"), res, err);
    out("bcdedit /set testsigning %s -> %lu", on ? "on" : "off", res.exit_code);
    if (!res.output.empty()) out("%s", res.output.c_str());
    out("");
    if (on) {
        out("вступает в силу после ребута. Secure Boot должен быть выключен,");
        out("иначе тестовый режим не поднимется вовсе.");
    } else {
        out("выключится после ребута");
    }
    return 0;
}

// ------------------------------------------------------------- collect ------
// Everything REPORT.bat used to do, but inside the binary so the GUI can call it.

int cmd_collect(void) {
    const fs::path root = self_dir() / "report";
    SYSTEMTIME st{};
    ::GetLocalTime(&st);
    wchar_t stamp[32];
    std::swprintf(stamp, 32, L"%04u%02u%02u-%02u%02u%02u", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
    const fs::path dir = root / (std::wstring(L"report-") + stamp);
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        out("не создаётся %s", win::to_utf8(dir.wstring()).c_str());
        return 1;
    }
    out("собираю в %s", win::to_utf8(dir.wstring()).c_str());

    auto dump_to = [&](const std::wstring& cmd, const wchar_t* name, bool is_self) {
        win::CmdResult res;
        std::string err;
        const fs::path target = dir / name;
        const bool started = is_self ? win::run_capture_exe(self_exe(), cmd, res, err)
                                     : win::run_capture(cmd, res, err);
        if (!started) {
            out("  %ls: НЕ ЗАПУСТИЛОСЬ: %s", name, err.c_str());
            return;
        }
        std::ofstream f(target, std::ios::binary);
        f << res.output;
        if (res.output.empty()) {
            // Empty output used to be written as a zero-byte file and looked like
            // normal quiet behaviour. It never is.
            out("  %ls  ПУСТО, код %lu - шаг не ответил", name, res.exit_code);
        } else if (res.exit_code != 0) {
            out("  %ls  %zu байт, код %lu (не 0 - смотри файл)", name, res.output.size(),
                res.exit_code);
        } else {
            out("  %ls  %zu байт, ок", name, res.output.size());
        }
    };

    dump_to(L"dump", L"01-after.txt", true);
    dump_to(L"ipconfig /all", L"02-ipconfig.txt", false);
    dump_to(L"systeminfo", L"03-systeminfo.txt", false);
    dump_to(L"bcdedit", L"04-bcdedit.txt", false);

    std::wstring svc = L"sc query EasyAntiCheat & sc query EasyAntiCheat_EOS & sc query BEService & "
                       L"sc query vgc & sc query vgk & sc query RobRunHwid";
    dump_to(svc, L"05-services.txt", false);
    dump_to(L"driver status", L"06-driver.txt", true);
    dump_to(L"selftest", L"08-selftest.txt", true);
    dump_to(L"gameclean", L"09-gameclean.txt", true);
    dump_to(L"powershell -NoProfile -Command \"$k = Get-TpmEndorsementKeyInfo -HashAlgorithm "
            L"Sha256; if ($k) { $k.PublicKeyHash } else { 'no tpm' }\"",
            L"07-tpm.txt", false);

    // journal + both smbios files from the newest apply
    const fs::path journal = newest_journal_dir();
    if (!journal.empty()) {
        const fs::path dest = dir / L"10-journal";
        fs::create_directories(dest, ec);
        for (const auto& entry : fs::directory_iterator(journal, ec)) {
            if (!entry.is_regular_file()) continue;
            fs::copy_file(entry.path(), dest / entry.path().filename(),
                          fs::copy_options::overwrite_existing, ec);
        }
        out("  journal: %s", win::to_utf8(journal.filename().wstring()).c_str());
    } else {
        out("  journal не найден - apply не запускался из этой папки");
    }

    const fs::path zip = self_dir() / (std::wstring(L"report-") + stamp + L".zip");
    win::CmdResult res;
    std::string err;
    const std::wstring ps = L"powershell -NoProfile -Command \"Compress-Archive -Path '" +
                            dir.wstring() + L"' -DestinationPath '" + zip.wstring() + L"' -Force\"";
    win::run_capture(ps, res, err);
    out("");
    if (fs::exists(zip, ec)) {
        out("готово: %s", win::to_utf8(zip.filename().wstring()).c_str());
        out("  этот файл и отправляй");
    } else {
        out("zip не собрался, отправляй папку: %s", win::to_utf8(dir.wstring()).c_str());
    }
    return 0;
}


// ----------------------------------------------------------- game leftovers --
// The "delete the game files and reinstall" step from the usual advice, but
// narrowed to names that actually belong to the game, and never silent.

int cmd_gameclean(const Options& opt) {
    out("записи об установке в реестре:");
    const auto installs = win::find_game_installs();
    if (installs.empty()) {
        out("  нет (игра ставилась без установщика либо имя другое)");
    } else {
        for (const auto& i : installs) {
            out("  %s", win::to_utf8(i.display).c_str());
            out("     путь: %s", win::to_utf8(i.location).c_str());
        }
    }
    out("");
    out("Steam:");
    for (const auto& root : win::steam_roots()) {
        out("  %s", win::to_utf8(root).c_str());
    }

    out("");
    out("ищу остатки игры и античита:");
    const auto found = win::find_game_leftovers();
    if (found.empty()) {
        out("  ничего не найдено по шаблонам robrun / rob run / rob_run / kefir");
        out("  (своя папка, её backup и report из поиска исключены всегда)");
        out("  это нормально: игра может быть установлена под другим именем папки");
        return 0;
    }

    uint64_t total = 0;
    for (const auto& f : found) {
        total += f.bytes;
        out("  %s  %8.1f MB  %s  [%s]", f.is_dir ? "dir " : "file",
            static_cast<double>(f.bytes) / (1024.0 * 1024.0), win::to_utf8(f.path).c_str(),
            f.why.c_str());
    }
    out("");
    out("итого: %zu записей, %.1f MB", found.size(),
        static_cast<double>(total) / (1024.0 * 1024.0));

    if (opt.dry_run || !opt.confirmed) {
        out("");
        out("ничего не удалено. Удалить всё перечисленное: gameclean --yes");
        out("после удаления проверь файлы игры в Steam: свойства -> установленные файлы -> проверить");
        return 0;
    }

    std::vector<std::string> results;
    std::string err;
    win::delete_found(found, results, err);
    out("");
    for (const auto& line : results) out("  %s", line.c_str());
    out("");
    out("дальше: Steam -> свойства игры -> установленные файлы -> проверить целостность");
    out("и ребут. Это сбрасывает клиентские файлы игры, но не железные идентификаторы");
    return 0;
}


// --------------------------------------------------------------- selftest ---
// When a run finishes "instantly" there are two possible readings: it really is
// that fast, or the child process died before doing anything. This prints enough
// state that the difference is visible instead of guessed.

int cmd_selftest(void) {
    wchar_t exe[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
    out("exe          %s", win::to_utf8(exe).c_str());
    out("папка        %s", win::to_utf8(self_dir().wstring()).c_str());
    out("админ        %s", win::is_elevated() ? "да" : "НЕТ (половина шагов откажет)");

    SYSTEM_INFO si{};
    ::GetNativeSystemInfo(&si);
    out("процессов    %lu", si.dwNumberOfProcessors);

    const fs::path sys = self_dir() / "hwid_filter.sys";
    std::error_code ec;
    if (fs::exists(sys, ec)) {
        out("драйвер      %s (%llu байт)", win::to_utf8(sys.filename().wstring()).c_str(),
            static_cast<unsigned long long>(fs::file_size(sys, ec)));
    } else {
        out("драйвер      НЕ НАЙДЕН рядом с exe (SMBIOS останется оригинальным)");
    }

    win::CmdResult res;
    std::string err;
    win::run_capture(L"sc query RobRunHwid", res, err);
    const bool running = res.output.find("RUNNING") != std::string::npos;
    out("служба       %s", running ? "загружена и работает" : "не загружена");

    out("");
    out("установки по реестру:");
    const auto installs = win::find_game_installs();
    if (installs.empty()) {
        out("  нет записи об игре в Uninstall - значит ставилась без установщика");
    } else {
        for (const auto& i : installs) {
            out("  %s", win::to_utf8(i.display).c_str());
            out("     путь: %s", win::to_utf8(i.location).c_str());
        }
    }

    out("");
    out("Steam:");
    const auto roots = win::steam_roots();
    if (roots.empty()) {
        out("  не найден (игра может быть от лаунчера Kefir - это нормально)");
    } else {
        for (const auto& r : roots) out("  %s", win::to_utf8(r).c_str());
    }

    out("");
    out("время пустого прохода по диску C: (проверка, что мы не спим):");
    const auto t0 = std::chrono::steady_clock::now();
    std::error_code dir_ec;
    size_t n = 0;
    for (const auto& e : fs::directory_iterator(fs::path(L"C:\\"),
                                               fs::directory_options::skip_permission_denied,
                                               dir_ec)) {
        (void)e;
        if (++n >= 200) break;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0).count();
    out("  %zu записей за %lld мс", n, static_cast<long long>(ms));

    out("");
    out("вывод этой строки прошёл через тот же канал, что и у кнопок в окне.");
    out("если в окне ты её видишь - канал рабочий, и \"моментально\" значит быстро,");
    out("а не сломано. Смотреть надо на код возврата под каждым шагом.");
    return 0;
}

void print_usage() {
    out("rob_run_spoofer — HWID spoofer для ROB RUN");
    out("");
    out("usage:");
    out("  spoofer dump");
    out("  spoofer apply [--seed N] [--dry-run] [--restart-adapters]");
    out("                [--skip-registry] [--skip-volume] [--skip-mac] [--skip-smbios]");
    out("  spoofer restore [--journal PATH]");
    out("  spoofer driver status");
    out("  spoofer driver push [--journal PATH]");
    out("  spoofer driver clear");
    out("  spoofer driver prologue");
    out("  spoofer prologue-file [PATH]");
    out("");
    out("  spoofer clean [--deep] [--browsers]  # temp, дампы, журналы, логи AC");
    out("                                       # cookies: только с --browsers");
    out("  spoofer netreset [--release-ip] [--firewall]");
    out("  spoofer stop-ac                     # остановить EAC/BattlEye/Vanguard");
    out("  spoofer purge-eac                   # снести ветки и папки EasyAntiCheat");
    out("  spoofer unlink-xbox [--appx]");
    out("  spoofer hosts [--remove]            # блок Xbox-доменов в hosts");
    out("  spoofer rename [--name NAME]        # имя ПК, вступает после ребута");
    out("");
    out("  spoofer svc-install                 # sc create + start hwid_filter.sys");
    out("  spoofer svc-remove");
    out("  spoofer testsigning on|off");
    out("  spoofer collect                     # собрать report-<дата>.zip");
    out("  spoofer gameclean [--yes]           # найти и снести остатки игры");
    out("  spoofer selftest                    # что видит exe: админ, служба, пути");
    out("");
    out("apply требует elevated процесс. dump и --dry-run — нет.");
}

}  // namespace

int run_cli(int argc, wchar_t** argv) {
    ::SetConsoleOutputCP(CP_UTF8);

    if (argc < 2) {
        print_usage();
        return 1;
    }

    // `--cli` is only a marker the GUI adds when it re-launches itself hidden.
    int first = 1;
    if (std::wstring(argv[1]) == L"--cli") {
        if (argc < 3) {
            print_usage();
            return 1;
        }
        first = 2;
    }

    const std::wstring cmd = argv[first];
    Options opt;
    for (int i = 2; i < argc; ++i) {
        const std::wstring a = argv[i];

        // `driver status` / `prologue-file C:\path` take a positional argument,
        // not a flag. Without this the positional word fell into the flag parser
        // and `driver status` answered "unknown flag: status".
        if (i == 2 && (cmd == L"driver" || cmd == L"prologue-file")) continue;
        auto next = [&](const wchar_t* flag) -> const wchar_t* {
            if (i + 1 >= argc) {
                out("%s требует значение", win::to_utf8(flag).c_str());
                return nullptr;
            }
            return argv[++i];
        };
        if (a == L"--seed") {
            const wchar_t* v = next(L"--seed");
            if (!v) return 1;
            opt.seed = static_cast<uint64_t>(_wcstoui64(v, nullptr, 0));
            opt.seed_set = true;
        } else if (a == L"--journal") {
            const wchar_t* v = next(L"--journal");
            if (!v) return 1;
            opt.journal_path = v;
        } else if (a == L"--dry-run") {
            opt.dry_run = true;
        } else if (a == L"--restart-adapters") {
            opt.restart_adapters = true;
        } else if (a == L"--skip-registry") {
            opt.do_registry = false;
        } else if (a == L"--skip-volume") {
            opt.do_volume = false;
        } else if (a == L"--skip-mac") {
            opt.do_mac = false;
        } else if (a == L"--release-ip") {
            opt.release_ip = true;
        } else if (a == L"--firewall") {
            opt.reset_firewall = true;
        } else if (a == L"--yes") {
            opt.confirmed = true;
        } else if (a == L"--browsers") {
            opt.clean_browsers = true;
        } else if (a == L"--deep") {
            opt.deep_clean = true;
        } else if (a == L"--appx") {
            opt.remove_appx = true;
        } else if (a == L"--remove") {
            opt.remove_hosts_block = true;
        } else if (a == L"--name") {
            const wchar_t* v = next(L"--name");
            if (!v) return 1;
            opt.new_name = v;
        } else if (a == L"--skip-smbios") {
            opt.do_smbios = false;
        } else {
            out("неизвестный флаг: %s", win::to_utf8(a).c_str());
            print_usage();
            return 1;
        }
    }

    if (cmd == L"dump") return cmd_dump();
    if (cmd == L"apply") return cmd_apply(opt);
    if (cmd == L"restore") return cmd_restore(opt);
    if (cmd == L"svc-install") return cmd_svc_install();
    if (cmd == L"svc-remove") return cmd_svc_remove();
    if (cmd == L"testsigning")
        return cmd_testsigning(argc > first + 1 ? std::wstring(argv[first + 1]) : L"on");
    if (cmd == L"collect") return cmd_collect();
    if (cmd == L"gameclean") return cmd_gameclean(opt);
    if (cmd == L"selftest") return cmd_selftest();
    if (cmd == L"clean") return cmd_clean(opt);
    if (cmd == L"netreset") return cmd_netreset(opt);
    if (cmd == L"stop-ac") return cmd_stop_ac();
    if (cmd == L"purge-eac") return cmd_purge_eac();
    if (cmd == L"hosts") return cmd_hosts(opt);
    if (cmd == L"unlink-xbox") return cmd_unlink_xbox(opt);
    if (cmd == L"rename") return cmd_rename(opt);
    if (cmd == L"prologue-file") {
        return cmd_prologue_file(argc > first + 1 ? std::wstring(argv[first + 1]) : std::wstring());
    }
    if (cmd == L"driver") {
        const std::wstring action =
            argc > first + 1 ? std::wstring(argv[first + 1]) : std::wstring(L"status");
        return cmd_driver(opt, action);
    }
    print_usage();
    return 1;
}

// The console build gets its entry point here. The GUI build links gui.cpp instead
// and defines HWID_NO_MAIN so there is exactly one entry point per binary.
#ifndef HWID_NO_MAIN
int wmain(int argc, wchar_t** argv) { return run_cli(argc, argv); }
#endif
