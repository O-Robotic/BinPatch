#include "LIEF/PE/Binary.hpp"
#include "LIEF/PE/Section.hpp"
#include "LIEF/PE/Import.hpp"
#include <ryml.hpp>
#include <vector>

struct ImportEdits {
    std::vector<LIEF::PE::Import> pending;
    bool forceRebuild = false;

    auto GetPendingImport(std::string_view name)
    {
        return std::find_if(pending.begin(), pending.end(),
            [name](const auto& import) { return import.name() == name; });
    }

    LIEF::PE::Import& GetOrCreatePendingImport(std::string_view name)
    {
        const auto found = GetPendingImport(name);
        return found == pending.end() ? pending.emplace_back(name) : *found;
    }
};

bool ProcessImportsDef(ryml::Tree& tree, LIEF::PE::Binary& pe, bool& bRebuildNeeded);