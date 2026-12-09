#include <stdafx.h>
#include <exports.h>
#include <yaml_utils.h>
#include <pattern_utils.h>

static bool ProcessExportAdd(LIEF::PE::Binary& binary, const ryml::ConstNodeRef exportDef)
{
    std::string_view name;
    uint16_t ordinal;

    const bool bOrdinalSpecified = YamlGetNumeric(exportDef, "ordinal", ordinal);
    const bool bNameSpecified = YamlGetStringView(exportDef, "name", name);

    if (bOrdinalSpecified == bNameSpecified)
    {
        fprintf(stderr, "Export add must have either a name or ordinal\n");
        return false;
    }

    LIEF::PE::Export* pExports;

    uint32_t rva = 0;
    ryml::ConstNodeRef rva_sig;

    if (YamlGetMap(exportDef, "rva_sig", rva_sig))
    {
        std::string_view sectionName;
        if (!YamlGetStringView(rva_sig, "section", sectionName))
        {
            fprintf(stderr, "No section name specified for new export entry\n");
            return false;
        }

        std::string_view sigString;
        if (!YamlGetStringView(rva_sig, "sig", sigString))
        {
            fprintf(stderr, "No sig specified for new export entry\n");
            return false;
        }

        if (sectionName.empty() || sigString.empty())
        {
            fprintf(stderr, "Bad rva_sig definition for export\n");
            return false;
        }

        LIEF::PE::Section* pSection = binary.get_section(sectionName);
        if (!pSection)
        {
            fprintf(stderr, "Section specified in rva_sig definition for export not found\n");
            return false;
        }

        std::span<const uint8_t> sectionData = pSection->writable_content();

        const auto [bytes, mask] = PatternToMaskedBytes(sigString);
        const uint8_t* pAddress = FindPattern(sectionData, bytes, mask);
        if (!pAddress)
        {
            fprintf(stderr, "Export signature not found\n");
            return false;
        }

        const uint32_t offset = static_cast<uint32_t>(pAddress - sectionData.data());
        rva = (uint32_t)pSection->virtual_address() + offset;
    }
    else if (!YamlGetNumeric(exportDef, "rva", rva))
    {
        fprintf(stderr, "Export entry must have RVA info\n");
        return false;
    }

    if (binary.has_exports())
    {
        pExports = binary.get_export();
    }
    else
    {
        LIEF::PE::Export exportTable;
        binary.set_export(exportTable);
        pExports = binary.get_export();
    }

    if (bNameSpecified)
    {
        printf("Adding export: Name: %.*s RVA: 0x%08" PRIX32 "\n", static_cast<int>(name.length()), name.data(), rva);
        pExports->add_entry(LIEF::PE::ExportEntry(name, rva));
    }
    else
    {
        printf("Adding export: Ordinal: %hu RVA: 0x%08" PRIX32 "\n", ordinal, rva);
        LIEF::PE::ExportEntry exportEntry;
        exportEntry.ordinal(ordinal);
        exportEntry.address(rva);
        pExports->add_entry(exportEntry);
    }

    return true;
}

static bool ProcessExport(LIEF::PE::Binary& binary, const ryml::ConstNodeRef exportDef)
{
    std::string_view op;
    if (!YamlGetStringView(exportDef, "op", op))
    {
        fprintf(stderr, "Export operation has no op\n");
        return false;
    }

    if (op == "add")
        return ProcessExportAdd(binary, exportDef);

    fprintf(stderr, "Unknown export op %.*s\n", static_cast<int>(op.length()), op.data());
    return false;
}

bool ProcessExportsDef(ryml::Tree& tree, LIEF::PE::Binary& pe, bool& rebuild)
{
    const ryml::ConstNodeRef exports = tree.crootref().find_child("exports");
    if (exports.invalid() || (exports.has_val() && exports.val_is_null()))
        return true;
    if (!exports.is_map())
        return false;

    const auto entries = exports.find_child("entries");
    const bool hasEntries = !entries.invalid() && !(entries.has_val() && entries.val_is_null());
    if (hasEntries && !entries.is_seq())
        return false;

    const bool replace = hasEntries && entries.num_children() != 0;
    if (YamlGetBool(exports, "clear", false))
    {
        if (!replace)
        {
            if (auto* directory = pe.export_dir())
            {
                directory->RVA(0);
                directory->size(0);
            }
            return true;
        }

        LIEF::PE::Export exportTable;
        if (const auto* oldExports = pe.get_export())
            exportTable.name(std::string(oldExports->name()));
        pe.set_export(exportTable);
    }

    if (replace)
    {
        for (const auto& entry : entries.children())
        {
            if (!ProcessExport(pe, entry))
                return false;
        }
        rebuild = true;
    }

    return true;
}