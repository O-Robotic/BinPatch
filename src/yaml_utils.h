#include <vector>
#include <c4/base64.hpp>
#include <ryml.hpp>

bool YamlGetByteList(ryml::ConstNodeRef seq, std::vector<uint8_t>& out);
bool YamlGetBinary(ryml::ConstNodeRef val, std::vector<uint8_t>& out);
bool YamlGetBytes(ryml::ConstNodeRef parent, ryml::csubstr key, std::vector<uint8_t>& data);
bool YamlGetMap(ryml::ConstNodeRef parent, ryml::csubstr key, ryml::ConstNodeRef& map);
bool YamlGetStringView(ryml::ConstNodeRef parent, ryml::csubstr key, std::string_view& str);
bool YamlGetString(ryml::ConstNodeRef parent, ryml::csubstr key, std::string& str);
bool YamlGetBool(ryml::ConstNodeRef parent, ryml::csubstr key, bool bDefault);

template<typename T, typename = typename std::enable_if<std::is_arithmetic<T>::value, T>::type>
bool YamlGetNumeric(ryml::ConstNodeRef node, T& val)
{
    if (node.invalid() || !node.has_val() || node.val_is_null()) {
        return false;
    }

    if (!ryml::from_chars(node.val(), &val)) {
        return false;
    }

    return true;
}

template<typename T, typename = typename std::enable_if<std::is_arithmetic<T>::value, T>::type>
bool YamlGetNumeric(ryml::ConstNodeRef parent, ryml::csubstr key, T& val)
{
    const ryml::ConstNodeRef node = parent.find_child(key);
    return YamlGetNumeric(node, val);
}