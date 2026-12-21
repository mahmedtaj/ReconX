#include "CveMatcher.hpp"
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <regex>
#include <algorithm>
#include <cctype>
#include "NvdApi.hpp"

using json = nlohmann::json;

namespace reconx {

static json cveDatabase;
static bool loaded = false;

// --- Semver-aware comparison -------------------------------------------------
static std::vector<long> parseVersionSegments(const std::string& v) {
    std::vector<long> parts;
    std::stringstream ss(v);
    std::string token;
    while (std::getline(ss, token, '.')) {
        std::string digits;
        for (char c : token) {
            if (std::isdigit(static_cast<unsigned char>(c))) digits += c;
            else break;
        }
        try { parts.push_back(digits.empty() ? 0 : std::stol(digits)); }
        catch (...) { parts.push_back(0); }
    }
    if (parts.empty()) parts.push_back(0);
    return parts;
}

static int compareVersions(const std::string& a, const std::string& b) {
    auto pa = parseVersionSegments(a);
    auto pb = parseVersionSegments(b);
    size_t n = std::max(pa.size(), pb.size());
    for (size_t i = 0; i < n; ++i) {
        long va = i < pa.size() ? pa[i] : 0;
        long vb = i < pb.size() ? pb[i] : 0;
        if (va < vb) return -1;
        if (va > vb) return 1;
    }
    return 0;
}

// Case-insensitive substring search. vsftpd's real banner is "vsFTPd"
// (mixed case), so a plain string::find() against a fixed-case literal
// silently misses it.
static bool ciContains(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); }
    );
    return it != haystack.end();
}

bool CveMatcher::loadDatabase(const std::string& path) {
    try {
        std::ifstream file(path);
        if (!file.is_open()) {
            std::cerr << "[WARN] CVE database not found at: " << path << "\n";
            return false;
        }
        file >> cveDatabase;
        loaded = true;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[WARN] CVE DB load failed: " << e.what() << "\n";
        return false;
    }
}

std::vector<CveInfo> CveMatcher::match(const std::string& serviceName, const std::string& banner) {
    std::vector<CveInfo> results;
    if (!loaded || banner.empty()) return results;

    std::string version;

    if (serviceName == "ssh") {
        std::regex sshRegex(R"(OpenSSH_(\d+\.\d+(?:\.\d+)?))");
        std::smatch sshMatch;
        if (std::regex_search(banner, sshMatch, sshRegex)) {
            version = sshMatch[1];
        }
    } else if (serviceName == "ftp") {
        std::regex ftpRegex(R"((?:vsftpd|ProFTPD)\s+(\d+\.\d+(?:\.\d+)?))", std::regex::icase);
        std::smatch ftpMatch;
        if (std::regex_search(banner, ftpMatch, ftpRegex)) {
            version = ftpMatch[1];
        }
    }

    if (version.empty()) {
        std::regex versionRegex(R"((\d+\.\d+(?:\.\d+)?))");
        std::smatch match;
        if (std::regex_search(banner, match, versionRegex)) {
            version = match[1];
        }
    }

    if (version.empty()) return results;

    std::string dbKey = serviceName;
    if (serviceName == "ssh") dbKey = "OpenSSH";
    else if (serviceName == "http" || serviceName == "http-alt") {
        if (ciContains(banner, "Apache")) dbKey = "Apache";
        else if (ciContains(banner, "nginx")) dbKey = "nginx";
        else if (ciContains(banner, "Tomcat")) dbKey = "Tomcat";
        else if (ciContains(banner, "Exchange")) dbKey = "Exchange";
    }
    else if (serviceName == "ftp") {
        if (ciContains(banner, "vsftpd")) dbKey = "vsftpd";
        else if (ciContains(banner, "ProFTPD")) dbKey = "ProFTPD";
    }
    else if (serviceName == "mysql") dbKey = "MySQL";
    else if (serviceName == "smb" || serviceName == "netbios-ssn") {
        // BUG FIX: port 445 ("smb") used to be mapped unconditionally to
        // the "SMB" DB key, which only stores Windows-native SMB protocol
        // CVEs (EternalBlue, Zerologon). On Linux hosts, 445/139 is served
        // by Samba -- a different codebase with its own CVEs -- so decide
        // from the banner instead: Samba banner -> "Samba" key, else "SMB".
        dbKey = ciContains(banner, "Samba") ? "Samba" : "SMB";
    }
    else if (serviceName == "irc") {
        if (ciContains(banner, "UnrealIRCd")) dbKey = "UnrealIRCd";
    }
    else if (serviceName == "postgresql") dbKey = "PostgreSQL";
    else if (serviceName == "rdp") dbKey = "RDP";
    else if (serviceName == "redis") dbKey = "Redis";

    if (!cveDatabase.contains(dbKey)) return results;

    for (const auto& entry : cveDatabase[dbKey]) {
        std::string dbVersion = entry.value("version", "");

        if (!dbVersion.empty() && compareVersions(version, dbVersion) == 0) {
            CveInfo info;
            info.cveId = entry.value("cve", "");
            info.severity = entry.value("severity", "");
            info.description = entry.value("desc", "");
            info.msfModule = entry.value("msf_module", "");
            results.push_back(info);
        }
    }

    if (results.empty() && !version.empty()) {
        auto apiResults = NvdApi::fetch(dbKey, version, 5000);
        for (auto& cve : apiResults) {
            cve.description = "[API] " + cve.description;
            results.push_back(cve);
        }
    }
    return results;
}

} // namespace reconx
