#include <stdafx.h>
#include <imports.h>
#include <yaml_utils.h>
#include <variant>

enum class ImportOp
{
    ADD,
    REMOVE
};

using ImportIdentifier = std::variant<std::string_view, uint16_t>;

static std::optional<ImportIdentifier> GetImportIdentifier(const ryml::ConstNodeRef entry)
{
    uint16_t ordinal = 0;
    std::string_view name;
    const bool hasOrdinal = YamlGetNumeric(entry, "ordinal", ordinal);
    const bool hasName = YamlGetStringView(entry, "name", name);

    if (hasOrdinal == hasName)
    {
        fprintf(stderr, "Import definition must have either a name or ordinal\n");
        return std::nullopt;
    }

    if (hasOrdinal)
    {
        if (ordinal == 0)
        {
            fprintf(stderr, "Invalid ordinal specified %u\n", static_cast<unsigned>(ordinal));
            return std::nullopt;
        }
        return ImportIdentifier{ ordinal };
    }

    if (name.empty())
    {
        fprintf(stderr, "Empty name specified for entry\n");
        return std::nullopt;
    }
    return ImportIdentifier{ name };
}

static bool RemoveEntry(LIEF::PE::Import& import, std::string_view name) { return import.remove_entry(std::string(name)); }
static bool RemoveEntry(LIEF::PE::Import& import, uint16_t ordinal) { return import.remove_entry(ordinal); }

static bool RemoveImport(LIEF::PE::Binary& binary, std::string_view moduleName,
    const ryml::ConstNodeRef entry, ImportEdits& edits)
{
    const auto identifier = GetImportIdentifier(entry);
    if (!identifier)
        return false;

    return std::visit([&](const auto& id) {
        for (auto& import : binary.imports())
        {
            if (import.name() == moduleName && RemoveEntry(import, id))
            {
                edits.forceRebuild = true;
                return true;
            }
        }

        const auto pending = edits.GetPendingImport(moduleName);
        return pending != edits.pending.end() && RemoveEntry(*pending, id);
        }, *identifier);
}

static void AddImport(LIEF::PE::Import& import, uint16_t ordinal, LIEF::PE::PE_TYPE type)
{
    const uint64_t ordinalFlag = type == LIEF::PE::PE_TYPE::PE32_PLUS ? 1ull << 63 : 1ull << 31;
    LIEF::PE::ImportEntry importEntry(ordinalFlag | ordinal, type);
    import.add_entry(importEntry);
}

static void AddImport(LIEF::PE::Import& import, std::string_view name, LIEF::PE::PE_TYPE type)
{
    (void)type;
    import.add_entry(name);
}

static bool AddImportEntry(LIEF::PE::Import& import_, const ryml::ConstNodeRef& entry, LIEF::PE::PE_TYPE type)
{
    if (!entry.is_map())
        return false;

    std::optional<ImportIdentifier> importIdentifier = GetImportIdentifier(entry);
    if (!importIdentifier)
        return false;

    std::visit([&](const auto& id) {
        AddImport(import_, id, type);
    }, *importIdentifier);

    return true;
}

static bool ProcessImportAdd(LIEF::PE::Binary& binary, ImportEdits& edits, const ryml::ConstNodeRef importDef)
{
    if (!importDef.is_map())
    {
        fprintf(stderr, "Import definition must be a map\n");
        return false;
    }

    std::string_view moduleName;
    if (!YamlGetStringView(importDef, "module", moduleName))
    {
        fprintf(stderr, "No module specified for adding an import\n");
        return false;
    }

    const ryml::ConstNodeRef entries = importDef.find_child("entries");
    if (entries.invalid() || !entries.is_seq() || entries.num_children() == 0)
    {
        fprintf(stderr, "Import definition must have at least one entry\n");
        return false;
    }

    printf("Adding import %.*s\n", static_cast<int>(moduleName.length()), moduleName.data());
    LIEF::PE::Import& new_import = edits.GetOrCreatePendingImport(moduleName);

    for (const ryml::ConstNodeRef entry : entries.children())
    {
        if (!AddImportEntry(new_import, entry, binary.type()))
            return false;
    }

    return true;
}

static bool ProcessImportEdit(LIEF::PE::Binary& binary, ImportEdits& edits, const ryml::ConstNodeRef importDef)
{
    std::string_view moduleName;
    if (!YamlGetStringView(importDef, "module", moduleName))
    {
        fprintf(stderr, "No module specified for modifying an import\n");
        return false;
    }

    if (YamlGetBool(importDef, "remove", false))
    {
        std::erase_if(edits.pending, [&](const auto& e) {
            if (e.name() != moduleName) return false;
            printf("Removing import %.*s that was added in the patch definition\n", static_cast<int>(moduleName.length()), moduleName.data());
            return true;
            });

        //Remove all instances of the import
        while (binary.remove_import(moduleName))
            edits.forceRebuild = true;

        return true;
    }

    if (!binary.get_import(moduleName) && edits.GetPendingImport(moduleName) == edits.pending.end())
    {
        fprintf(stderr, "No import exists for module %.*s\n", static_cast<int>(moduleName.length()), moduleName.data());
        return false;
    }

    ryml::ConstNodeRef entries = importDef.find_child("entries");
    if (entries.invalid() || !entries.is_seq() || !entries.num_children())
    {
        fprintf(stderr, "Import modification must have at least one entry\n");
        return false;
    }

    for (const auto& entry : entries.children())
    {
        std::string_view op;
        if (!YamlGetStringView(entry, "op", op))
        {
            fprintf(stderr, "Import entry modification specified with no op\n");
            return false;
        }

        if (op == "add")
        {
            if (!AddImportEntry(edits.GetOrCreatePendingImport(moduleName), entry, binary.type()))
                return false;
        }
        else if (op == "remove")
        {
            if (!RemoveImport(binary, moduleName, entry, edits))
                return false;
        }
        else
        {
            fprintf(stderr, "Unknown import entry op %.*s\n", static_cast<int>(op.length()), op.data());
            return false;
        }
    }

    return true;
}

static bool ProcessImport(LIEF::PE::Binary& binary, ImportEdits& edits, const ryml::ConstNodeRef importDef)
{
    std::string_view mode;
    if (!YamlGetStringView(importDef, "mode", mode))
        return false;

    if (mode == "add")
        return ProcessImportAdd(binary, edits, importDef);
    else if (mode == "edit")
        return ProcessImportEdit(binary, edits, importDef);

    fprintf(stderr, "Unknown import mode %.*s\n", static_cast<int>(mode.length()), mode.data());
    return false;
}

bool ProcessImportsDef(ryml::Tree& tree, LIEF::PE::Binary& pe, bool& bRebuildNeeded)
{
    const ryml::ConstNodeRef imports = tree.crootref().find_child("imports");

    if (imports.invalid() || (imports.has_val() && imports.val_is_null()))
        return true;

    if (!imports.is_seq()) {
        fprintf(stderr, "Invalid imports block\n");
        return false;
    }

    ImportEdits edits;

    for (const ryml::ConstNodeRef import : imports)
    {
        if (!ProcessImport(pe, edits, import))
            return false;
    }

    bRebuildNeeded |= edits.forceRebuild;
    for (auto& import : edits.pending)
    {
        if (import.entries().empty())
            continue;
        pe.add_import(import.name()) = std::move(import);
        bRebuildNeeded |= true;
    }

    return true;
}

