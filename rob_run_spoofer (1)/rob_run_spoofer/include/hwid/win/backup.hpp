// Original-value journal. Every value the spoofer touches is recorded here
// before it is touched, and `restore` replays the journal backwards. Piping
// through this is the only thing that makes an apply reversible.
#pragma once

#include "hwid/win/reg.hpp"

#include <cstdint>

#include <string>
#include <vector>

namespace hwid::win {

class Journal {
public:
    // Creates <root_dir>\backup\<stamp>\ and starts writing there.
    bool open(const std::wstring& root_dir, std::string& err);

    void reg_change(HKEY root, const RegValue& original);
    void volume_change(const std::wstring& root, uint64_t original_serial);
    void mac_change(const std::wstring& class_subkey, const std::wstring& original);
    void smbios_export(const std::wstring& path);
    void note(const std::string& text);

    bool flush(std::string& err);
    const std::wstring& dir() const { return dir_; }

private:
    std::wstring dir_;
    std::vector<std::string> lines_;
    bool open_ = false;
};

// Rename happens after the journal was written, so the old host name is
// appended to the newest journal dir instead of opening a second one. Without
// this, `restore` would silently leave the renamed machine renamed.
bool journal_append_hostname(const std::wstring& journal_dir, const std::wstring& old_name,
                             std::string& err);

// Applies a journal file in reverse order. Returns the per-line results.
bool restore_from(const std::wstring& journal_path, std::vector<std::string>& results,
                  std::string& err);

}  // namespace hwid::win
