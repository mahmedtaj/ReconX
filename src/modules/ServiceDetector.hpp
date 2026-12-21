#pragma once

#include <string>
#include <cstdint>
#include "../core/Types.hpp"

namespace reconx {

class ServiceDetector {
public:
    // Port number se common service ka naam guess karna (e.g., 22 -> ssh)
    static std::string getServiceName(uint16_t port);

    // Open port se banner collect karna (Safe mode)
    // Returns raw banner string. If no banner, returns empty string.
    static std::string grabBanner(const std::string& ip, uint16_t port, int timeoutMs);
};

} // namespace reconx
